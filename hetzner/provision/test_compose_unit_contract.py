#!/usr/bin/env python3
"""Every committed Compose stack must agree with the unit template's image pin.

The contract, and why each assertion exists, is in `test_compose_unit_contract.md`.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import tempfile
import unittest

import branchleft_deploy as bd
from branchleft_deploy import (
    ABSENT,
    DECLARED,
    DISABLED,
    IMAGE_PROVIDED_HEALTHCHECK,
    ComposeParseError,
    healthcheck_states,
)

HETZNER = pathlib.Path(__file__).resolve().parent.parent

# A bare `EnvironmentFile=` clears every prior assignment (systemd.exec(5):
# "If the empty string is assigned to this option, the list of file to read is
# reset, all prior assignments have no effect").
RESET_DIRECTIVE = "EnvironmentFile="
# The same file is also asserted on, in [Unit]. An assert is evaluated before
# ExecStartPre and before any EnvironmentFile is read, so the [Service] reset
# above cannot reach it -- an inline-pinned stack needs both resets or it
# cannot start at all.
ASSERT_RESET_DIRECTIVE = "AssertPathExists="
# An empty Assert*= clears the WHOLE asserts list, not just the named directive (proven on edge1's systemd 257:
# `AssertPathExists=<missing> AssertPathIsDirectory=` exits 0, alone it exits 1). So a guard forbidding one spelling is
# evadable by another, and one requiring a spelling is satisfied by a line that resets nothing.
ANY_ASSERT_RESET = re.compile(r"\AAssert[A-Za-z]*=\s*\Z")
ANY_ASSERT_SET = re.compile(r"\AAssert[A-Za-z]*=\s*\S")

# Compose interpolates `${VAR}`; the stack needs a secrets file if it reads any
# variable other than the image pin. `IMAGE` is excluded by name rather than by
# position so a stack whose only variable is the pin is correctly read as
# needing no secrets.
COMPOSE_VARIABLE = re.compile(r"\$\{(?!IMAGE[}:])([A-Za-z_][A-Za-z0-9_]*)")

EXPECTED_SERVICES_DIRECTORY = pathlib.Path(__file__).resolve().parent / "expected_services"


def read_expected_services() -> dict[str, set[str]]:
    """Every service the parser must find, per stack, from expected_services/STACK.txt.
    One file per stack, so PRs adding services to different stacks do not meet on a line. A stack with a compose file
    and no service file, or the reverse, fails the exact comparison in `WaitSignalContractTests`.
    """
    expected: dict[str, set[str]] = {}
    for path in sorted(EXPECTED_SERVICES_DIRECTORY.glob("*.txt")):
        lines = path.read_text(encoding="utf-8").splitlines()
        expected[path.stem] = {line.strip() for line in lines if line.strip()}
    return expected


# Every service the parser must find, per stack: an exact set, so a skipped service cannot go unasserted.
# Adding a service means adding it to its stack's file in expected_services/, where its health signal is decided.
EXPECTED_SERVICES: dict[str, set[str]] = read_expected_services()

# The stacks every assertion above is about: exactly the ones whose Compose file
# this repository commits, which is what `stack_compose_files()` globs and what
# `EXPECTED_SERVICES` pins. Derived from that table rather than restated, so
# there is one place a stack is added and no second list to forget.
CONTRACT_COVERS = frozenset(EXPECTED_SERVICES)

# The instances the same template starts whose Compose file lives in another
# Full reasoning: `test_compose_unit_contract.md`.
CONTRACT_DOES_NOT_REACH: dict[str, str] = {
    "website": (
        "branchLeft/website commits deploy/compose.yml and deploys it through "
        "the unscoped wrapper from its own CI. That repository is the only "
        "thing that reads the file, and it runs no equivalent of this module."
    ),
    "nextcloud-backup": (
        "The nightly backup program: its source is branchLeft/ghost-platform's "
        "control/provision/nextcloud_backup.py, downloaded at a pinned commit by "
        "ansible/roles/nextcloud_backup and run by a systemd service, not a Compose "
        "stack. Nothing committed here is a Compose file for it, so nothing here "
        "sees whether it declares a health signal."
    ),
    "db": (
        "branchLeft/ghost-platform commits db/stack/compose.yml for the "
        "database host. Same shape as website: committed in that repository, "
        "deployed through the wrapper, unread here."
    ),
    "export-bundler": (
        "The export bundler: its source is branchLeft/ghost-platform's services/export-bundler, "
        "vendored under ansible/roles/export_bundler and run by that role. Nothing committed here "
        "is a Compose file for it, so nothing here sees whether it declares a health signal."
    ),
    "adapters": (
        "The scanning-storage verdict host: its source is branchLeft/ghost-platform's "
        "adapters/scanning-storage, and the broker's release bundle names its path "
        "(/opt/branchleft/adapters/scanning-storage/verdict-host/main.js). Nothing "
        "committed here is a Compose file for it, so nothing here sees whether it "
        "declares a health signal."
    ),
    "blog": (
        "One instance per tenant, rendered by branchLeft/ghost-platform's "
        "infra/tenant/compose.ts and never committed as a Compose file at all, "
        "so there is no file for any static check here to read. `blog` is the "
        "only slug this repository names; the set is open, and a slug granted "
        "a deploy slot on a host appears in no file here."
    ),
    "tenant-a": (
        "A placeholder tenant slug, the example instance the "
        "ansible/roles/tenant_compose role's Molecule scenario starts, which is "
        "why a fixture here names it. Real tenant instances are rendered by "
        "branchLeft/ghost-platform's infra/tenant/compose.ts and never committed "
        "as a Compose file at all, the same as `blog`, so no Compose file exists "
        "for this one and nothing here sees whether a tenant declares a health "
        "signal."
    ),
    "demo-": (
        "The prefix of one instance per demo slot, `demo-<slot>`: the scan reads "
        "the name up to the placeholder. Provisioned by branchLeft/ghost-platform's "
        "demo-host/provision and never committed as a Compose file at all, so "
        "there is no file here for any static check to read."
    ),
    "warmup-controller": (
        "branchLeft/shared-infra's ansible/roles/warmup_controller installs a "
        "systemd service and timer on ops1 under their own account. It is not a "
        "Compose stack, no Compose file for it is committed, and so there is no "
        "health signal for this contract to read."
    ),
    "demo-1": (
        "One named instance of the demo family, slot 1 (demo-1). The demo1_build role's holder list "
        "names its slot Compose file, and the broker writes that file at run time from render-core, so "
        "no Compose file for it is committed in this repository. Provisioned by "
        "branchLeft/ghost-platform's demo-host/provision like every other demo slot."
    ),
    "demo-0-a": (
        "One named instance of the same demo family, slot 0 colour a, which the "
        "ansible/roles/demo1_build role's test watches by path. Provisioned by "
        "branchLeft/ghost-platform's demo-host/provision like every other demo "
        "slot; it is written out here because a test fixture names it, and no "
        "Compose file for it exists in this repository."
    ),
    "demo-host": (
        "Not an instance of the template: `/opt/branchleft/demo-host` is the "
        "directory the ansible/roles/demo1_build role stages the pinned programs "
        "of branchLeft/ghost-platform's demo-host/provision into. It is "
        "registered because the scan reads the path as a stack name. No Compose "
        "file exists for it anywhere."
    ),
    "demo-gate": (
        "A ghost-platform demo-host stack, vendored: branchLeft/ghost-platform owns it."
    ),
    "demo-edge": (
        "The demo host's edge stack, `branchleft-compose@demo-edge`, named by the slot wrapper "
        "vendored from branchLeft/ghost-platform's demo-host/provision, and also the name the scan "
        "reads from `/etc/branchleft/demo-edge.image.env`, the front door's image pin written by "
        "ansible/roles/demo1_build and read by the demo1_edge role's docker run unit. No Compose "
        "file for it is committed here, and none exists elsewhere that this module reads, so "
        "nothing here sees whether it declares a health signal."
    ),
    "demo-sidecar": (
        "Not an instance of the template: `/etc/branchleft/demo-sidecar.image.env` "
        "is the image pin the drain sidecar of branchLeft/ghost-platform's "
        "demo-host/provision reads, named in the ansible/roles/demo1_build "
        "documentation. It is registered because the scan reads the path as a "
        "stack name. No Compose file exists for it anywhere."
    ),
    "broker": (
        "Not an instance of the template: `/opt/branchleft/broker` is the path of "
        "the broker program, which runs under its own unit installed by the "
        "ansible/roles/broker_deploy role. It is registered because the scan reads "
        "the path as a stack name. The program is built from branchLeft/ghost-platform "
        "services/broker, and no Compose file exists for it anywhere."
    ),
    "adapters": (
        "Not an instance of the template: `/opt/branchleft/adapters` is a directory inside the "
        "site's container image, named in render-core's rendered output "
        "(`/opt/branchleft/adapters/scanning-storage/verdict-host/main.js`), carried in the broker "
        "release bundle at branchLeft/shared-infra's ansible/roles/broker_deploy. It is registered because the scan reads "
        "the path as a stack name. No Compose file exists for it anywhere."
    ),
    "enrol-tenant-backup": (
        "Not an instance of the template: the name of the backup enrolment's program, its "
        "units and its environment file, which branchLeft/shared-infra's ansible/roles/tenant_backup_enrol role "
        "installs on ops1 (a root path unit and oneshot). It is registered because the scan "
        "reads the paths as a stack name. No Compose file exists for it anywhere."
    ),
    "erase-tenant-backup": (
        "Not an instance of the template: the name of the program that takes a departed "
        "customer's backups away, named in branchLeft/shared-infra's ansible/roles/tenant_backup_enrol "
        "documentation. It is registered because the scan reads the name as a stack name. "
        "No Compose file exists for it anywhere."
    ),
    "backup-worker": (
        "branchLeft/ghost-platform commits the backup worker's programs and "
        "systemd units, and no Compose file for it. This repository names it "
        "only in the paths of the backup_worker Ansible role. It is a systemd "
        "unit, not an instance of the Compose template, and nothing here sees "
        "whether that repository declares a health signal for it."
    ),
    "media-backup": (
        "branchLeft/ghost-platform commits the weekly media backup program, and no "
        "Compose file for it. This repository names it only in the paths of the "
        "media_backup Ansible role. It is a systemd unit, not an instance of the "
        "Compose template, and nothing here sees whether that repository declares "
        "a health signal for it."
    ),
    "ring-controller": (
        "branchLeft/ghost-platform commits the ring controller's programs and "
        "systemd units, and no Compose file for it. This repository names it only "
        "in the /opt/branchleft/ring-controller and /etc/branchleft/ring-controller "
        "paths of the ansible/roles/ring_controller_host role. It is a systemd unit, "
        "not an instance of the Compose template, and nothing here sees whether that "
        "repository declares a health signal for it."
    ),
    "provisioning-controller": (
        "branchLeft/ghost-platform commits the provisioning controller's programs, "
        "and no Compose file for it. This repository names it only in the "
        "/opt/branchleft/provisioning-controller and /etc/branchleft/provisioning-controller "
        "paths of the ansible/roles/provisioning_controller_host role. It is a systemd "
        "unit, not an instance of the Compose template, and nothing here sees whether "
        "that repository declares a health signal for it."
    ),
    "health-collect": (
        "Not an instance of the template: branchLeft/ghost-platform commits the portal "
        "health collector's program and its systemd service and timer under portal/host, "
        "and no Compose file for it. This repository names it only in the "
        "/etc/branchleft/health-collect.env path of that service, which the "
        "ansible/roles/health_collector_host role carries as a pinned copy. It is a "
        "systemd unit, and nothing here sees whether that repository declares a health "
        "signal for it."
    ),
    "support-access-collect": (
        "Not an instance of the template: branchLeft/ghost-platform commits the support-access "
        "collector's program and its systemd service and timer under portal/host, and no "
        "Compose file for it. This repository names it only in the "
        "/etc/branchleft/support-access-collect.env path of that service, which the "
        "ansible/roles/support_access_collect_host role carries as a pinned copy. It is a "
        "systemd unit, and nothing here sees whether that repository declares a health "
        "signal for it."
    ),
    "demo-tenant": (
        "Not an instance of the template on this host: `demo-tenant` is the slot name of "
        "the demo tenant, rendered by branchLeft/ghost-platform's render-core, whose "
        "secrets template header names `/etc/branchleft/demo-tenant.env` on the app host. "
        "The ansible/roles/provisioning_controller_host role of branchLeft/shared-infra "
        "holds that template and the slot's stack parameters for the provisioning "
        "controller. No Compose file for it is committed here, and nothing here sees "
        "whether that repository declares a health signal for it."
    ),
    "state-copy": (
        "branchLeft/ghost-platform commits the state copy's installer and its "
        "systemd units, and no Compose file for it. This repository names it only "
        "in the /etc/branchleft/state-copy.env path the backup_restore Ansible "
        "role writes. It is a systemd unit, not an instance of the Compose "
        "template, and nothing here sees whether that repository declares a "
        "health signal for it."
    ),
    "restore-drill": (
        "branchLeft/ghost-platform commits the restore drill's installer and its "
        "systemd units, and no Compose file for it. This repository names it only "
        "in the /etc/branchleft/restore-drill.env path the backup_restore Ansible "
        "role writes. It is a systemd unit, not an instance of the Compose "
        "template, and nothing here sees whether that repository declares a "
        "health signal for it."
    ),
    "control-plane-backup": (
        "Not an instance of the template: `/opt/branchleft/control-plane-backup` is "
        "the directory the ansible/roles/control_plane_backup role of "
        "branchLeft/shared-infra installs its backup program into, which a systemd "
        "oneshot service and timer of that role run. It never starts through "
        "branchleft-compose@ or branchleft-deploy; it reads the `control-plane` "
        "instance's database container, whose health signal is pinned above. It is "
        "registered because the scan reads the path as a stack name. No Compose "
        "file exists for it anywhere."
    ),
    "binlog-pull": (
        "Not an instance of the template: `/opt/branchleft/binlog-pull` is the "
        "directory the ansible/roles/binlog_pull role of branchLeft/shared-infra "
        "installs its binary-log pull program into, and `/etc/branchleft/binlog-pull.env` "
        "is its settings file, which a systemd oneshot service and timer of that "
        "role run. It never starts through branchleft-compose@ or branchleft-deploy; "
        "it dials the tenant database host's MySQL port over TLS. It is registered "
        "because the scan reads the path as a stack name. No Compose file exists "
        "for it anywhere."
    ),
    "ntfy-pager": (
        "Not an instance of the template: `/etc/branchleft/ntfy-pager.env` is the "
        "secrets file of the ntfy pager, written by the ansible/roles/ntfy_pager "
        "role of branchLeft/shared-infra and loaded by the monitoring instance's "
        "drop-in (the monitoring_stack role writes monitoring.env, and no two roles "
        "write one path). It is registered because the scan reads the path as a "
        "stack name. No Compose file exists for it anywhere."
    ),
    "abuse-page": (
        "Not an instance of the template: `/opt/branchleft/abuse-page` is the "
        "directory the ansible/roles/mx1_abuse_page role of branchLeft/shared-infra "
        "installs its program into, which a systemd oneshot service and timer of "
        "that role run on the mail host. It never starts through "
        "branchleft-compose@ or branchleft-deploy. It is registered because the "
        "scan reads the path as a stack name. No Compose file exists for it "
        "anywhere."
    ),
    "mx1-abuse-page": (
        "Not an instance of the template: `/etc/branchleft/mx1-abuse-page.env` is "
        "the token file of the abuse-report page, written by the "
        "ansible/roles/mx1_abuse_page role of branchLeft/shared-infra and read by "
        "that role's program. It is registered because the scan reads the path as "
        "a stack name. No Compose file exists for it anywhere."
    ),
    "mail-spool": (
        "An instance of the template on the demo host, and its Compose text is "
        "rendered by branchLeft/ghost-platform's render-core and committed there "
        "as a golden file, never here. The ansible/roles/demo1_egress_spool role "
        "of this repository fetches that golden at a pinned commit and checks the "
        "posture the host depends on, so the health signal of the service is "
        "declared in that repository and nothing here reads it."
    ),
    "mail-spool-for-all-tenant-sites": (
        "An instance of the template on the app host appt1: its Compose text is rendered by "
        "branchLeft/ghost-platform's render-core and committed there as a golden file, never here. "
        "The ansible/roles/tenant_mail_spool role of this repository holds a pinned copy of that "
        "golden inside the role and checks the posture the host depends on; its read-back asks for "
        "a healthy container, so the health signal of the service is declared in that repository "
        "and nothing here reads it."
    ),
    "status": (
        "Not an instance of the template: `/opt/branchleft/status` is the project "
        "directory of the Gatus status page, which the ansible/roles/status_page "
        "role of branchLeft/shared-infra brings up with plain `docker compose`, "
        "never through branchleft-compose@ or branchleft-deploy. The role renders "
        "its Compose file from a template and checks health itself, from the host, "
        "because the scratch image cannot carry a healthcheck. It is registered "
        "because the scan reads the path as a stack name. No `*/stack/compose.yml` "
        "exists for it."
    ),
    "status-uptime": (
        "Not an instance of the template: `/opt/branchleft/status-uptime` is the directory "
        "the ansible/roles/status_page role of branchLeft/shared-infra installs the 90-day "
        "uptime collector into, which a systemd oneshot service and timer of that role run "
        "against the status page. It never starts through branchleft-compose@ or "
        "branchleft-deploy. It is registered because the scan reads the path as a stack "
        "name. No Compose file exists for it anywhere."
    ),
    "dbt1": (
        "An instance of the template on the tenant database host, started through "
        "branchleft-deploy. Its Compose text is rendered from a Jinja template by the "
        "ansible/roles/db_t1 role of branchLeft/shared-infra and is never committed as "
        "a Compose file, and the scan reads only `*/stack/compose.yml`, so it cannot "
        "read this one. Its health signal, a real query that pins the server version, "
        "is held by that role's unit tests, and the deploy wrapper refuses a Compose "
        "file with a service that declares none."
    ),
    "publicpress-website": (
        "An instance of the template on app1, started through branchleft-deploy. Its Compose "
        "file is committed in the ansible/roles/publicpress_website_app1 role of "
        "branchLeft/shared-infra, not under a `*/stack/compose.yml` path, so the scan cannot "
        "read it. That role's unit tests load branchleft_deploy.py and require "
        "health_signal_gaps to find no gap in it."
    ),
    "wedding-website": (
        "An instance of the template on app1, started through branchleft-deploy. Its Compose "
        "file is committed in the ansible/roles/wedding_website_app1 role of "
        "branchLeft/shared-infra, not under a `*/stack/compose.yml` path, so the scan cannot "
        "read it. That role's unit tests load branchleft_deploy.py and require "
        "health_signal_gaps to find no gap in it."
    ),
    "sweego-receiver": (
        "An instance of the template on edge1, started through the shared unit. Its Compose "
        "text is rendered from a Jinja template by the ansible/roles/sweego_receiver role of "
        "branchLeft/shared-infra and is never committed as a Compose file, and the scan reads "
        "only `*/stack/compose.yml`, so it cannot read this one. Its health signal is held by "
        "that role's unit tests, which parse the rendered file and refuse a service without one."
    ),
}

# The stack-name rule the deploy wrapper actually applies, reused rather than
# restated: a wrapper widened to accept more names than this scan looks for
# would leave the wider names invisible to it, which is the drift this whole
# module exists to refuse.
STACK_NAME_FRAGMENT = bd.STACK_NAME.pattern.removeprefix(r"\A").removesuffix(r"\Z")


# Every written shape naming one instance of the template. Placeholders (`%i`, `<stack>`, `${stack}`, `@.service`)
# are excluded by the character class, since none begins with a lowercase letter. The shapes are built here, by a
# function of the name class, so ansible/checks/test_deploy_tooling_probe_name.py takes them from here, holding no copy.
def stack_mention_shapes(name_class: str) -> tuple[re.Pattern[str], ...]:
    """Return each written shape that names one instance, its name matched by ``name_class``."""
    return (
        re.compile(rf"branchleft-compose@({name_class})"),
        re.compile(rf"/opt/branchleft/({name_class})"),
        # The `.env` suffix is required so `/etc/branchleft/deploy-slots`, which is
        # the slot register's directory and not a stack, is not read as one.
        re.compile(rf"/etc/branchleft/({name_class})(?:\.image)?\.env"),
        re.compile(rf"branchleft-slot:({name_class})"),
    )


STACK_MENTIONS = stack_mention_shapes(STACK_NAME_FRAGMENT)

REPOSITORY = HETZNER.parent

# Every suffix the tree holds bar the excused ones, so the scan reads it all. A suffix in neither this list nor
# UNSCANNED_SUFFIXES fails the census rather than going silently unscanned. `.local` is the shape that matters:
# it names an overlay convention, so hand-written config.yaml.local YAML is not matched by the `.yaml` entry.
SCANNED_SUFFIXES = frozenset(
    {
        "",
        ".Caddyfile",
        ".age",
        ".asc",
        ".authoring",
        ".conf",
        ".enforcing",
        ".golden",
        ".gotmpl",
        ".hex",
        ".in",
        ".j2",
        ".js",
        ".json",
        ".jsonl",
        ".local",
        ".md",
        ".mjs",
        ".mode",
        ".netdev",
        ".path",
        ".path-route",
        ".pub",
        ".py",
        ".service",
        ".sh",
        ".state-gateway",
        ".timer",
        ".tmpfiles",
        ".tmpl",
        ".toml",
        ".trusted-session",
        ".ts",
        ".txt",
        ".webhook",
        ".yaml",
        ".yml",
    }
)

# Suffixes deliberately not read, with why. An entry here is the only way a file
# type leaves the scan, and it has to be a claim about the file holding no text
# this repository authored -- not a claim that it happens to name no stack.
UNSCANNED_SUFFIXES: dict[str, str] = {
    ".pyc": (
        "compiled bytecode. The source it was compiled from is scanned, and a "
        "name reachable only through a stale .pyc is not one anybody wrote down."
    ),
}

# Pruned during the walk, not after: node_modules alone holds more files than the rest of the tree.
# Membership is pinned by its own test: every name here must be a directory this repo does not author, or one edit
# would remove that directory from every assertion below.
UNSCANNED_DIRECTORIES: dict[str, str] = {
    ".git": "git's own object store",
    ".worktrees": "sibling checkouts of this same repository",
    "node_modules": "installed dependencies",
}


def scanned_files() -> list[pathlib.Path]:
    """The files the stack-name scan reads.
    Test modules are skipped: their fixtures invent stack names for hosts that do not exist, and including them would
    make every test case a classification decision. Skipping them also keeps the two tables out of their own scan.
    """
    return sorted(
        path
        for path in walked_files()
        if not path.name.startswith("test_") and path.suffix in SCANNED_SUFFIXES
    )


def walked_files() -> list[pathlib.Path]:
    """Every git-tracked file under the tree the scan is allowed to see, before filtering.

    Full reasoning: `test_compose_unit_contract.md`.
    """
    tracked = subprocess.run(
        ["git", "ls-files"],
        cwd=REPOSITORY,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    # A tracked symlink to a directory (the monitoring_stack role's `files/stack`)
    # has no text to read here; its target is walked at its own path under hetzner/.
    return [
        path
        for path in (REPOSITORY / relative for relative in tracked)
        if not path.is_dir()
        and not any(part in UNSCANNED_DIRECTORIES for part in path.relative_to(REPOSITORY).parts)
    ]


# A row of a table naming one instance of the template. The instances are held once, in the two
# registers above; a second list of them in the README is a copy that goes stale unmentioned.
REACH_ROW_INSTANCE = re.compile(
    rf"^\|\s*`branchleft-compose@({STACK_NAME_FRAGMENT})`", re.MULTILINE
)


def documented_instance_rows(readme: pathlib.Path) -> list[str]:
    """Return the instances the README lists one per table row, for each row that names one."""
    return REACH_ROW_INSTANCE.findall(readme.read_text(encoding="utf-8"))


# A directory under hetzner/ holding another profile's stack, keyed by directory and giving the instance it runs as.
# edge-t's stack is the tenant profile of instance `edge` (one unit, branchleft-compose@edge), so no file names `edge-t`;
# the directory is registered so the scan reads it as named. Full reasoning: `test_compose_unit_contract.md`.
PROFILE_DIRECTORIES = {"edge-t": "edge"}


def stacks_named_in_this_repository() -> dict[str, set[str]]:
    """Stack instance names this repository writes down, each with where.

    Full reasoning: `test_compose_unit_contract.md`.
    """
    found: dict[str, set[str]] = {}
    for path in scanned_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in STACK_MENTIONS:
            for match in pattern.finditer(text):
                found.setdefault(match.group(1), set()).add(str(path.relative_to(REPOSITORY)))
    for drop_in in sorted(HETZNER.glob("*/systemd/*.override.conf")):
        stack = drop_in.name.removesuffix(".override.conf")
        found.setdefault(stack, set()).add(str(drop_in.relative_to(REPOSITORY)))
    for directory, instance in PROFILE_DIRECTORIES.items():
        if instance in found:
            found.setdefault(directory, set()).update(found[instance])
    return found


def stack_states() -> dict[str, dict[str, str]]:
    """`healthcheck_states` for every committed stack, keyed by stack."""
    return {
        stack: healthcheck_states(compose.read_text(encoding="utf-8"))
        for stack, compose in stack_compose_files().items()
    }


def secrets_directive(stack: str) -> re.Pattern[str]:
    """The stack's own secrets file, in any form systemd resolves to it.
    The leading dash is optional and `%i` expands to the instance name, so both forms are the same directive.
    Matching only the literal path would fail a correct drop-in and wrongly report that the stack has no secrets.
    """
    return re.compile(rf"\AEnvironmentFile=-?/etc/branchleft/(?:{re.escape(stack)}|%i)\.env\Z")


def stack_compose_files() -> dict[str, pathlib.Path]:
    """Every committed stack, keyed by the systemd instance name it runs as.
    The instance name is the directory holding `stack/`: the template's WorkingDirectory=/opt/branchleft/%i is what deploy rsyncs into.
    """
    return {path.parent.parent.name: path for path in sorted(HETZNER.glob("*/stack/compose.yml"))}


def drop_in_for(stack: str) -> pathlib.Path | None:
    """The instance drop-in for a stack, wherever in the tree it is committed.
    Searched, not derived: drop-ins are committed beside the story that introduced them, so `edge.override.conf` lives under monitoring/.
    """
    matches = sorted(HETZNER.glob(f"*/systemd/{stack}.override.conf"))
    if not matches:
        return None
    if len(matches) > 1:
        raise AssertionError(f"more than one drop-in for {stack}: {matches}")
    return matches[0]


def unit_lines(drop_in: pathlib.Path) -> list[str]:
    """Stripped, non-comment lines of the `[Unit]` section, in file order."""
    return section_lines(drop_in, "Unit")


def service_lines(drop_in: pathlib.Path) -> list[str]:
    """Stripped, non-comment lines of the `[Service]` section, in file order.
    Order matters: systemd applies directives in it, so a reset after a re-added file clears it again.
    """
    return section_lines(drop_in, "Service")


def section_lines(unit_file: pathlib.Path, section: str) -> list[str]:
    """Stripped, non-comment lines of the named `[section]`, in file order."""
    return section_lines_of_text(unit_file.read_text(encoding="utf-8"), section)


def section_lines_of_text(unit_text: str, section: str) -> list[str]:
    """`section_lines` over unit text, so a test can feed it a unit it made up."""
    lines = []
    in_section = False
    for raw in unit_text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            in_section = line == f"[{section}]"
            continue
        if in_section and line and not line.startswith("#"):
            lines.append(line)
    return lines


class UnparseableUnitValue(ValueError):
    """A retry directive's value is not a number systemd would read."""


INFINITY = float("inf")

# systemd.time(7): a bare number is seconds, and a unit may follow it.
DURATION_TOKEN = re.compile(
    r"(?P<number>\d+(?:\.\d+)?)\s*"
    r"(?P<unit>usec|us|msec|ms|seconds|second|sec|s|minutes|minute|min|m|hours|hour|hr|h)?"
)
SECONDS_PER_UNIT = {
    "us": 0.000001,
    "usec": 0.000001,
    "ms": 0.001,
    "msec": 0.001,
    "s": 1,
    "sec": 1,
    "second": 1,
    "seconds": 1,
    "m": 60,
    "min": 60,
    "minute": 60,
    "minutes": 60,
    "h": 3600,
    "hr": 3600,
    "hour": 3600,
    "hours": 3600,
}


def parse_seconds(value: str) -> float:
    """`30`, `30s`, `1min` and `1min 30s` as seconds; `infinity` is INFINITY.
    Raises:
        UnparseableUnitValue: when any part of the value is not a duration.
    """
    text = value.strip()
    if text == "infinity":
        return INFINITY
    total = 0.0
    position = 0
    while position < len(text):
        token = DURATION_TOKEN.match(text, position)
        if token is None:
            raise UnparseableUnitValue(f"`{value}` is not a duration systemd reads")
        total += float(token["number"]) * SECONDS_PER_UNIT[token["unit"] or "s"]
        position = token.end()
        while position < len(text) and text[position].isspace():
            position += 1
    if position == 0:
        raise UnparseableUnitValue(f"`{value}` is not a duration systemd reads")
    return total


def last_assignment(lines: list[str], directive: str) -> str | None:
    """The whole last `directive=` line, or None: systemd lets the last one win."""
    matching = [line for line in lines if line.startswith(f"{directive}=")]
    return matching[-1] if matching else None


MINIMUM_RESTART_SECONDS = 15
MINIMUM_START_LIMIT_BURST = 3
MAXIMUM_START_LIMIT_BURST = 10
RESTART_DIRECTIVES = ("Restart", "RestartSec")
START_LIMIT_PREFIX = "StartLimit"


def retry_faults(unit_text: str) -> list[str]:
    """Every way the template's retry lines break the contract, each naming its line.
    Raises:
        UnparseableUnitValue: when RestartSec=, StartLimitIntervalSec= or StartLimitBurst= holds a non-number.
    """
    unit = section_lines_of_text(unit_text, "Unit")
    service = section_lines_of_text(unit_text, "Service")
    faults = []
    pause_seconds: float | None = None
    interval_seconds: float | None = None
    timeout_seconds: float | None = None

    restart = last_assignment(service, "Restart")
    if restart is None:
        faults.append("[Service] has no `Restart=on-failure`")
    elif restart != "Restart=on-failure":
        faults.append(f"[Service] `{restart}` is not `Restart=on-failure`")

    pause = last_assignment(service, "RestartSec")
    if pause is None:
        faults.append(f"[Service] has no `RestartSec=` of at least {MINIMUM_RESTART_SECONDS}s")
    else:
        pause_seconds = parse_seconds(pause.partition("=")[2])
        if pause_seconds < MINIMUM_RESTART_SECONDS:
            faults.append(f"[Service] `{pause}` is under {MINIMUM_RESTART_SECONDS}s")

    timeout = last_assignment(service, "TimeoutStartSec")
    if timeout is None:
        faults.append("[Service] has no finite `TimeoutStartSec=`")
    else:
        timeout_seconds = parse_seconds(timeout.partition("=")[2])
        if timeout_seconds == 0 or timeout_seconds == INFINITY:
            timeout_seconds = None
            faults.append(
                f"[Service] `{timeout}` is not finite: systemd reads 0 and infinity as no "
                "timeout, so a hung start never fails and is never retried or counted"
            )

    interval = last_assignment(unit, "StartLimitIntervalSec")
    if interval is None:
        faults.append("[Unit] has no finite `StartLimitIntervalSec=`")
    else:
        interval_seconds = parse_seconds(interval.partition("=")[2])
        if interval_seconds == 0 or interval_seconds == INFINITY:
            interval_seconds = None
            faults.append(
                f"[Unit] `{interval}` is not finite: systemd reads 0 and infinity as no limit"
            )

    burst = last_assignment(unit, "StartLimitBurst")
    if burst is None:
        faults.append(f"[Unit] has no `StartLimitBurst=` of at least {MINIMUM_START_LIMIT_BURST}")
    else:
        count = burst.partition("=")[2].strip()
        if not count.isdigit():
            raise UnparseableUnitValue(f"`{burst}` is not a whole number")
        if int(count) < MINIMUM_START_LIMIT_BURST:
            faults.append(f"[Unit] `{burst}` is under {MINIMUM_START_LIMIT_BURST}")
        elif int(count) > MAXIMUM_START_LIMIT_BURST:
            faults.append(f"[Unit] `{burst}` is over {MAXIMUM_START_LIMIT_BURST}")
        elif (
            pause_seconds is not None
            and interval_seconds is not None
            and timeout_seconds is not None
        ):
            # The limit trips on the burst-th start within the interval. A start that hangs runs to its timeout and the
            # retry follows one pause later, so the burst-th start comes (burst - 1) x (timeout + pause) after the first.
            # A start that fails at once is the shorter case, covered too.
            spacing = timeout_seconds + pause_seconds
            if (int(count) - 1) * spacing >= interval_seconds:
                faults.append(
                    f"[Unit] `{burst}` with `{pause}`, `{timeout}` and `{interval}` can never "
                    f"trip for a start that hangs to its timeout: ({int(count)} - 1) x "
                    f"({timeout_seconds:g}s + {pause_seconds:g}s) is not under "
                    f"{interval_seconds:g}s"
                )
    return faults


def drop_in_retry_faults(drop_in_text: str) -> list[str]:
    """Every `Restart*=` or `StartLimit*=` line an instance drop-in sets, in either section.
    An instance drop-in is applied over the template, so such a line replaces the template's bound for that one stack.
    """
    lines = section_lines_of_text(drop_in_text, "Unit") + section_lines_of_text(
        drop_in_text, "Service"
    )
    return [
        f"`{line}` overrides the template's retry bound"
        for line in lines
        if line.partition("=")[0].strip() in RESTART_DIRECTIVES
        or line.startswith(START_LIMIT_PREFIX)
    ]


def classify_stacks() -> tuple[list[tuple[str, pathlib.Path]], list[tuple[str, pathlib.Path]]]:
    """`(inline_pinned, image_env)` stacks, each as `(stack, compose)` pairs."""
    inline_pinned, image_env = [], []
    for stack, compose in stack_compose_files().items():
        text = compose.read_text(encoding="utf-8")
        (image_env if bd.resolves_image_from_env(text) else inline_pinned).append((stack, compose))
    return inline_pinned, image_env


class ComposeUnitContractTests(unittest.TestCase):
    def test_the_repository_actually_has_stacks_of_both_kinds(self):
        """Globs that matched nothing would pass every assertion below."""
        inline_pinned, image_env = classify_stacks()
        self.assertIn("monitoring", [stack for stack, _ in inline_pinned])
        self.assertIn("edge", [stack for stack, _ in image_env])

    def test_no_stack_reaches_for_image_in_a_form_that_survives_an_empty_pin(self):
        """`${IMAGE:-default}` and `$IMAGE` classify as inline-pinned, so the
        assertions below would demand a reset -- which drops the pin file while
        the fallback quietly resolves to a hardcoded reference."""
        for stack, compose in stack_compose_files().items():
            with self.subTest(stack=stack):
                self.assertFalse(
                    bd.has_fail_open_image_reference(compose.read_text(encoding="utf-8")),
                    f"{compose} uses ${{IMAGE:-default}} or $IMAGE; use ${{IMAGE}} or "
                    "${IMAGE:?message}, which fail closed on an empty pin",
                )

    def test_an_inline_pinned_stack_resets_the_mandatory_image_pin(self):
        inline_pinned, _ = classify_stacks()
        for stack, _compose in inline_pinned:
            with self.subTest(stack=stack):
                drop_in = drop_in_for(stack)
                self.assertIsNotNone(
                    drop_in,
                    f"{stack} pins its images inline, so nothing will ever write "
                    f"/etc/branchleft/{stack}.image.env, and the unit cannot start "
                    f"without it. It needs a {stack}.override.conf resetting "
                    "EnvironmentFile= in its [Service] section.",
                )
                self.assertIn(
                    RESET_DIRECTIVE,
                    service_lines(drop_in),
                    f"{drop_in} must contain a bare `EnvironmentFile=` line under "
                    f"[Service]: {stack} pins its images inline, so branchleft-deploy "
                    f"will refuse to write /etc/branchleft/{stack}.image.env and the "
                    "unit will fail to start on a missing EnvironmentFile.",
                )

    def test_an_inline_pinned_stack_resets_the_image_pin_assert(self):
        """The [Service] EnvironmentFile reset is not enough on its own.

        Full reasoning: `test_compose_unit_contract.md`.
        """
        inline_pinned, _ = classify_stacks()
        for stack, _compose in inline_pinned:
            with self.subTest(stack=stack):
                drop_in = drop_in_for(stack)
                self.assertIsNotNone(drop_in, f"{stack} has no drop-in at all")
                lines = unit_lines(drop_in)
                resets = [i for i, line in enumerate(lines) if ANY_ASSERT_RESET.match(line)]
                self.assertTrue(
                    resets,
                    f"{drop_in} must contain a bare `Assert...=` line under "
                    f"[Unit]: {stack} pins its images inline, so nothing will ever "
                    f"write /etc/branchleft/{stack}.image.env, and the template's "
                    "assert on it blocks the start before the [Service] "
                    "EnvironmentFile= reset is ever consulted.",
                )
                # Order matters, as for the EnvironmentFile reset below: systemd applies directives in file order, so an assert
                # set after the reset is back in force and the stack is unstartable again, with the reset still reading as handled.
                set_after = [i for i, line in enumerate(lines) if ANY_ASSERT_SET.match(line)]
                if set_after:
                    self.assertGreater(
                        max(resets),
                        max(set_after),
                        f"{drop_in} sets an Assert...= after its reset. systemd "
                        "applies directives in file order, so the later assert is "
                        f"in force and {stack} cannot start -- the reset above it "
                        "makes the file read as though it were.",
                    )

    def test_an_image_pinned_stack_keeps_the_image_pin_assert(self):
        """The mirror of the rule above: a ${IMAGE} stack must NOT reset it.
        Resetting it there would let the unit start with no pin file and resolve whatever `latest` meant at that moment,
        the exact fall-back the assert exists to prevent.
        """
        _, image_env = classify_stacks()
        for stack, _compose in image_env:
            with self.subTest(stack=stack):
                drop_in = drop_in_for(stack)
                if drop_in is None:
                    continue
                offenders = [line for line in unit_lines(drop_in) if ANY_ASSERT_RESET.match(line)]
                self.assertEqual(
                    offenders,
                    [],
                    f"{drop_in} carries {offenders}, which clears the whole asserts "
                    f"list -- but {stack} resolves its image from ${{IMAGE}} and must "
                    "fail to start on a missing pin rather than fall back to an "
                    "unpinned reference. Any empty Assert...= does this, not only "
                    "AssertPathExists=.",
                )

    def test_an_image_pinned_stack_keeps_the_mandatory_image_pin(self):
        _, image_env = classify_stacks()
        for stack, _compose in image_env:
            with self.subTest(stack=stack):
                drop_in = drop_in_for(stack)
                if drop_in is None:
                    continue
                self.assertNotIn(
                    RESET_DIRECTIVE,
                    service_lines(drop_in),
                    f"{drop_in} resets EnvironmentFile=, which drops the mandatory "
                    f"image pin for a stack that does resolve ${{IMAGE}}. {stack} "
                    "would then start on whatever tag its Compose file happens to "
                    "carry, which is the failure the no-leading-dash prevents.",
                )

    def test_a_reset_re_adds_the_secrets_file_of_a_stack_that_reads_one(self):
        """A reset drops `-/etc/branchleft/%i.env` along with the pin.
        Both are template assignments. Demand it only of a stack that interpolates a variable: otherwise it forces a second
        EnvironmentFile that nothing writes, which is this defect one level down.
        """
        inline_pinned, _ = classify_stacks()
        for stack, compose in inline_pinned:
            with self.subTest(stack=stack):
                variables = set(
                    COMPOSE_VARIABLE.findall(
                        bd.strip_yaml_comments(compose.read_text(encoding="utf-8"))
                    )
                )
                if not variables:
                    continue
                drop_in = drop_in_for(stack)
                self.assertIsNotNone(drop_in, f"{stack} has no drop-in to re-add its secrets file")
                lines = service_lines(drop_in)
                pattern = secrets_directive(stack)
                re_added = [index for index, line in enumerate(lines) if pattern.match(line)]
                self.assertTrue(
                    re_added,
                    f"{drop_in} resets EnvironmentFile= without re-adding "
                    f"/etc/branchleft/{stack}.env, so the stack would start with none "
                    f"of its secrets: {sorted(variables)}.",
                )
                resets = [index for index, line in enumerate(lines) if line == RESET_DIRECTIVE]
                self.assertTrue(resets, f"{drop_in} re-adds a secrets file but never resets")
                self.assertLess(
                    max(resets),
                    max(re_added),
                    f"{drop_in} has an `EnvironmentFile=` reset after the re-added "
                    "secrets file. systemd applies directives in file order, so the "
                    "later reset clears it again and the stack starts with no "
                    "EnvironmentFile at all.",
                )


class ComposeHealthcheckParserTests(unittest.TestCase):
    """The parser's failure direction, against shapes the committed stacks lack.
    Every assertion in `WaitSignalContractTests` is a statement about what the parser found, so a parser that finds
    nothing asserts nothing while reporting success: unreadable shapes must raise, not return an empty mapping.
    """

    PLAIN = """\
name: fixture
services:
  probed:
    image: example
    healthcheck:
      test: ['CMD', 'true']
  bare:
    image: example
"""

    def probe(self, text: str) -> dict[str, str]:
        return healthcheck_states(text)

    def test_it_reads_a_plain_stack(self):
        self.assertEqual(self.probe(self.PLAIN), {"probed": DECLARED, "bare": ABSENT})

    def test_an_anchor_on_the_service_header_is_an_error(self):
        anchored = self.PLAIN.replace("  probed:", "  probed: &probed")
        with self.assertRaises(ComposeParseError):
            self.probe(anchored)

    def test_an_inline_mapping_service_is_an_error(self):
        inline = "name: fixture\nservices:\n  probed: {image: example}\n"
        with self.assertRaises(ComposeParseError):
            self.probe(inline)

    def test_a_service_nested_at_the_wrong_depth_is_an_error(self):
        nested = "name: fixture\nservices:\n    probed:\n      image: example\n"
        with self.assertRaises(ComposeParseError):
            self.probe(nested)

    def test_a_quoted_or_spaced_services_key_still_opens_the_section(self):
        """A `services:` the top-level matcher misses ends the section early.
        Nothing raises on that; the services after it simply go missing, so both YAML-legal spellings are matched.
        """
        for spelling in ('"services":', "services :"):
            with self.subTest(spelling=spelling):
                self.assertEqual(
                    self.probe(self.PLAIN.replace("services:", spelling, 1)),
                    {"probed": DECLARED, "bare": ABSENT},
                )

    def test_a_disabled_healthcheck_is_told_from_an_absent_one(self):
        """`disable: true` leaves the key in place; the two are not the same claim."""
        disabled = self.PLAIN.replace(
            "    healthcheck:\n      test: ['CMD', 'true']\n",
            "    healthcheck:\n      disable: true\n",
        )
        self.assertEqual(self.probe(disabled), {"probed": DISABLED, "bare": ABSENT})

    def test_an_inline_disabled_healthcheck_is_told_from_an_absent_one(self):
        inline = self.PLAIN.replace(
            "    healthcheck:\n      test: ['CMD', 'true']\n",
            "    healthcheck: {disable: true}\n",
        )
        self.assertEqual(self.probe(inline), {"probed": DISABLED, "bare": ABSENT})

    def test_test_none_is_the_other_way_to_switch_a_probe_off(self):
        """Docker's other disable idiom, in the spellings Compose accepts."""
        for spelling in (
            "    healthcheck:\n      test: ['NONE']\n",
            '    healthcheck:\n      test: ["NONE"]\n',
            "    healthcheck:\n      test: NONE\n",
            "    healthcheck:\n      test:\n        - NONE\n",
            "    healthcheck: {test: ['NONE']}\n",
        ):
            with self.subTest(spelling=spelling.strip()):
                text = self.PLAIN.replace(
                    "    healthcheck:\n      test: ['CMD', 'true']\n", spelling
                )
                self.assertEqual(self.probe(text), {"probed": DISABLED, "bare": ABSENT})

    def test_a_disable_outside_the_healthcheck_block_says_nothing_about_the_probe(self):
        """Scoped to the block, not the service: `disable:` is an ordinary Compose key elsewhere.
        A search across the whole service would read a same-named label as a switched-off probe and excuse a covered service.
        """
        elsewhere = self.PLAIN.replace(
            "      test: ['CMD', 'true']\n",
            "      test: ['CMD', 'true']\n    labels:\n      disable: true\n",
        )
        self.assertEqual(self.probe(elsewhere), {"probed": DECLARED, "bare": ABSENT})


class WaitSignalContractTests(unittest.TestCase):
    """`docker compose up --wait` is only a deploy signal where healthchecks are."""

    def test_the_parser_still_reads_the_committed_stacks(self):
        """An exact set: a service the parser missed is a service nothing asserts."""
        found = {stack: set(services) for stack, services in stack_states().items()}
        self.assertEqual(
            found,
            EXPECTED_SERVICES,
            "the committed stacks and expected_services/ disagree. Add a new stack or "
            "service there (one file per stack), deciding its health signal as you do -- do not relax this "
            "assertion, it is what stops a parser miss from passing silently.",
        )

    def test_every_service_declares_a_healthcheck_or_carries_one_in_its_image(self):
        for stack, services in stack_states().items():
            for service, state in services.items():
                with self.subTest(stack=stack, service=service):
                    if (stack, service) in IMAGE_PROVIDED_HEALTHCHECK:
                        continue
                    self.assertEqual(
                        state,
                        DECLARED,
                        f"{stack}: `{service}` has no working healthcheck ({state}), so "
                        "`docker compose up --wait` waits only for it to be running. "
                        "A container that starts and dies is transiently running, so "
                        "the unit start succeeds in front of a crash loop and "
                        "branchleft-deploy never rolls the image back. Nothing else "
                        "in the unit looks. Give it a healthcheck, or name it in "
                        "IMAGE_PROVIDED_HEALTHCHECK with the image's own instruction. "
                        "There is no third answer, and adding one is a change to this "
                        "module rather than to a table it already reads.",
                    )

    def test_an_image_provided_healthcheck_is_neither_restated_nor_switched_off(self):
        """Only `ABSENT` leaves the image's own probe in force.
        A Compose-level probe replaces the image's outright, and `disable: true` removes it: for a service named here that is
        its only health signal, while every assertion above reads it as covered.
        """
        states = stack_states()
        for stack, service in IMAGE_PROVIDED_HEALTHCHECK:
            with self.subTest(stack=stack, service=service):
                self.assertEqual(
                    states.get(stack, {}).get(service),
                    ABSENT,
                    f"{stack}: `{service}` is named in IMAGE_PROVIDED_HEALTHCHECK, so "
                    "its Compose file must carry no `healthcheck:` key at all. A "
                    "declared one replaces the image's; a disabled one removes it.",
                )

    def test_every_named_service_still_exists(self):
        """A stale entry silently widens the rule for whatever is named next."""
        real = {
            (stack, service) for stack, services in stack_states().items() for service in services
        }
        for table, name in ((IMAGE_PROVIDED_HEALTHCHECK, "IMAGE_PROVIDED_HEALTHCHECK"),):
            for entry in table:
                with self.subTest(table=name, entry=entry):
                    self.assertIn(
                        entry,
                        real,
                        f"{name} names {entry}, which no committed stack defines. "
                        "Remove it rather than leaving it to match a future service "
                        "of the same name.",
                    )

    def test_nothing_is_excused_without_a_reason(self):
        for table in (
            IMAGE_PROVIDED_HEALTHCHECK,
            UNSCANNED_SUFFIXES,
            UNSCANNED_DIRECTORIES,
        ):
            for entry, reason in table.items():
                with self.subTest(entry=entry):
                    self.assertTrue(reason.strip(), f"{entry} is excused with no reason")


class UnitTemplateAssumptionTests(unittest.TestCase):
    """The tests above are only meaningful while the template still reads this way.
    Matched as whole `[Service]` lines, not substrings: a commented-out or relocated directive would satisfy a substring
    check while systemd applied nothing, leaving the contract asserted and unenforced.
    """

    def setUp(self):
        self.unit_file = HETZNER / "provision" / "branchleft-compose@.service"
        self.lines = service_lines(self.unit_file)
        self.unit_section_lines = section_lines(self.unit_file, "Unit")

    def test_the_image_pin_is_still_mandatory(self):
        self.assertIn("EnvironmentFile=/etc/branchleft/%i.image.env", self.lines)

    def test_a_missing_pin_is_asserted_before_the_mandatory_environment_file_load(self):
        """Without this, a missing pin surfaces only as systemd's generic "Failed to load environment files", naming neither
        the file nor the cause. The assert must stay in `[Unit]`, evaluated before any command spawns; in `[Service]`,
        an `ExecStartPre=` would hit the same generic failure first.
        """
        self.assertIn(
            "AssertPathExists=/etc/branchleft/%i.image.env",
            self.unit_section_lines,
            "the [Unit] section no longer asserts the image pin exists -- a "
            "missing pin will regress to systemd's unnamed generic failure.",
        )

    def test_the_secrets_file_is_still_optional(self):
        self.assertIn("EnvironmentFile=-/etc/branchleft/%i.env", self.lines)

    def test_the_pull_skips_an_image_the_host_already_holds(self):
        """A restart must not need the registry for an image already present.

        `--policy missing` makes Compose skip a digest-pinned image the host
        already holds, so a ghcr outage cannot stop a restart or a reboot.
        A bare `pull` always asks the registry, and a failed pull fails the
        start because the line has no leading dash. The leading dash lets a
        pull failure of any kind (an unknown flag on an older Compose, or the
        registry being down) not block the start; a missing image still fails
        at `up`.
        """
        self.assertIn(
            "ExecStartPre=-/usr/bin/docker compose pull --quiet --policy missing",
            self.lines,
            "the unit's pull contacts the registry on every start: a restart "
            "during a registry outage fails before the stack starts.",
        )

    def test_the_start_still_waits(self):
        """Without `--wait` the healthchecks above are diagnostic and nothing more."""
        self.assertIn(
            "ExecStart=/usr/bin/docker compose up -d --remove-orphans --wait",
            self.lines,
        )

    def test_a_restart_reruns_start_unconditionally(self):
        """`systemctl restart` always reruns ExecStart, whatever RemainAfterExit says.
        The rolling-replace property depends on it: restart runs a stop ahead of ExecStart, and Type=oneshot with
        RemainAfterExit=yes makes a start after that stop unconditional, not a no-op against an active unit.
        """
        self.assertIn("Type=oneshot", self.lines)
        self.assertIn("RemainAfterExit=yes", self.lines)

    def test_a_restart_never_tears_the_stack_down_first(self):
        """No `ExecStop`, so a restart's stop transition executes nothing.

        Full reasoning: `test_compose_unit_contract.md`.
        """
        self.assertEqual(
            [line for line in self.lines if line.startswith("ExecStop=")],
            [],
            "the unit has an ExecStop. `systemctl restart` runs it before "
            "every ExecStart, so its return turns every restart back into a "
            "full stop-then-start of the whole stack.",
        )

    def test_the_wait_is_the_only_post_start_signal(self):
        """No `ExecStartPost` stands behind `--wait`, and adding one is a decision.
        A post-start `docker compose ps` lands between a crash loop's restarts and cannot tell a changed service from one in backoff.
        Docker's health state machine answers both: a container with a healthcheck goes `unhealthy` on entering `restarting`, and --wait fails on that.
        """
        self.assertEqual(
            [line for line in self.lines if line.startswith("ExecStartPost=")],
            [],
            "the unit has an ExecStartPost. If a post-start assertion is being "
            "reintroduced, replace this test with one that states what it "
            "guarantees that `--wait` does not.",
        )


EXEC_START_RESET = "ExecStart="
FORCE_RECREATE_START = (
    "ExecStart=/usr/bin/docker compose up -d --remove-orphans --wait --force-recreate"
)


class MonitoringForceRecreateTests(unittest.TestCase):
    """A bind-mounted config change is invisible to

    Full reasoning: `test_compose_unit_contract.md`.
    """

    def test_monitoring_overrides_exec_start_to_force_recreate(self):
        drop_in = drop_in_for("monitoring")
        self.assertIsNotNone(drop_in, "monitoring has no override.conf to check")
        lines = service_lines(drop_in)
        self.assertIn(
            FORCE_RECREATE_START,
            lines,
            f"{drop_in} must set `{FORCE_RECREATE_START}` under [Service]: "
            "without --force-recreate, a restart of this stack only picks up "
            "a bind-mounted config change (alerts.yml, prometheus.yml, the "
            "Alertmanager template) when Compose's own config hash also "
            "changed for an unrelated reason, which a config-only edit never "
            "does.",
        )

    def test_the_exec_start_override_resets_before_it_sets(self):
        """A reset-then-set pair, same shape as the `EnvironmentFile=` one above.
        Without the bare `ExecStart=` reset, systemd appends this ExecStart to the template's; each one runs in sequence,
        so a missing reset runs `docker compose up` twice per restart instead of once with `--force-recreate`.
        """
        drop_in = drop_in_for("monitoring")
        lines = service_lines(drop_in)
        resets = [index for index, line in enumerate(lines) if line == EXEC_START_RESET]
        forced = [index for index, line in enumerate(lines) if line == FORCE_RECREATE_START]
        self.assertTrue(resets, f"{drop_in} sets ExecStart without a preceding bare reset")
        self.assertTrue(forced, f"{drop_in} never sets the force-recreate ExecStart")
        self.assertLess(
            max(resets),
            max(forced),
            f"{drop_in} has the ExecStart reset after the force-recreate line -- "
            "systemd applies directives in file order, so the later reset "
            "clears it again and the unit falls back to no ExecStart at all.",
        )

    def test_edge_stays_selective(self):
        """`edge` keeps the template's default: no ExecStart override at all.
        It restarts on every per-tenant image bump, and force-recreating the whole stack each time would take every tenant offline;
        so `edge.override.conf` must not copy `monitoring`'s override.
        """
        drop_in = drop_in_for("edge")
        self.assertIsNotNone(drop_in, "edge has no override.conf to check")
        lines = service_lines(drop_in)
        self.assertNotIn(
            EXEC_START_RESET,
            lines,
            f"{drop_in} resets ExecStart. `edge` is restarted per-tenant by "
            "branchleft-deploy and must keep the template's selective, "
            "hash-based recreate -- a force-recreate here takes every tenant "
            "offline to change one, the regression branchLeft/shared-infra#171 fixed.",
        )

    def test_the_template_itself_stays_selective(self):
        """The shared template's own ExecStart carries no --force-recreate.
        A future stack that commits no override inherits the template, and that default must stay the selective, per-service
        recreate that `edge` and every multi-tenant instance depends on; `monitoring` is the exception, not a template-wide change.
        """
        template_lines = service_lines(HETZNER / "provision" / "branchleft-compose@.service")
        self.assertIn(
            "ExecStart=/usr/bin/docker compose up -d --remove-orphans --wait",
            template_lines,
        )
        self.assertNotIn(FORCE_RECREATE_START, template_lines)


class UnitRetryContractTests(unittest.TestCase):
    """A failed start retries a bounded number of times, and a deploy still sees the failure.
    Each fault below is fed to `retry_faults` as unit text, so the refusal itself is tested, not only the real file's pass.
    """

    unit_file = HETZNER / "provision" / "branchleft-compose@.service"
    # A unit that meets the contract, so that each fault below is the only
    # thing wrong with its text and does not move with the real template.
    compliant_unit = (
        "[Unit]\nStartLimitIntervalSec=3600\nStartLimitBurst=5\n\n"
        "[Service]\nType=oneshot\nTimeoutStartSec=600\nRestart=on-failure\nRestartSec=30s\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )

    def without_line(self, directive: str) -> str:
        kept = [
            line
            for line in self.compliant_unit.splitlines()
            if not line.startswith(f"{directive}=")
        ]
        return "\n".join(kept) + "\n"

    def with_line(self, directive: str, value: str) -> str:
        """The compliant unit with `directive=` set to `value` where it already sits."""
        original = next(
            line for line in self.compliant_unit.splitlines() if line.startswith(f"{directive}=")
        )
        return self.compliant_unit.replace(original, f"{directive}={value}")

    def test_the_template_meets_the_retry_contract(self):
        self.assertEqual(retry_faults(self.unit_file.read_text(encoding="utf-8")), [])

    def test_the_compliant_unit_the_faults_start_from_has_none(self):
        self.assertEqual(retry_faults(self.compliant_unit), [])

    def test_a_template_without_restart_is_refused(self):
        faults = retry_faults(self.without_line("Restart"))
        self.assertEqual(len(faults), 1, faults)
        self.assertIn("no `Restart=on-failure`", faults[0])

    def test_every_other_restart_policy_is_refused_naming_its_line(self):
        for policy in ("always", "on-success", "no", "on-abnormal"):
            with self.subTest(policy=policy):
                text = self.with_line("Restart", policy)
                faults = retry_faults(text)
                self.assertEqual(len(faults), 1, faults)
                self.assertIn(f"`Restart={policy}`", faults[0])

    def test_a_later_restart_line_overrides_an_earlier_one(self):
        text = self.compliant_unit.replace("[Install]", "Restart=no\n\n[Install]")
        faults = retry_faults(text)
        self.assertEqual(len(faults), 1, faults)
        self.assertIn("`Restart=no`", faults[0])

    def test_a_restart_pause_under_fifteen_seconds_is_refused_naming_its_line(self):
        for pause in ("14s", "5", "1500ms", "0", "0s"):
            with self.subTest(pause=pause):
                text = self.with_line("RestartSec", pause)
                faults = retry_faults(text)
                self.assertEqual(len(faults), 1, faults)
                self.assertIn(f"`RestartSec={pause}` is under 15s", faults[0])

    def test_a_missing_restart_pause_is_refused(self):
        faults = retry_faults(self.without_line("RestartSec"))
        self.assertEqual(len(faults), 1, faults)
        self.assertIn("no `RestartSec=`", faults[0])

    def test_a_restart_pause_in_the_wrong_section_does_not_count(self):
        text = self.without_line("RestartSec").replace("[Unit]", "[Unit]\nRestartSec=30s", 1)
        faults = retry_faults(text)
        self.assertEqual(len(faults), 1, faults)
        self.assertIn("no `RestartSec=`", faults[0])

    def test_durations_are_read_as_systemd_reads_them(self):
        for spelling, seconds in (
            ("30", 30),
            ("30s", 30),
            ("30 s", 30),
            ("1min", 60),
            ("1min 30s", 90),
            ("2m", 120),
            ("1h", 3600),
            ("1500ms", 1.5),
            ("infinity", INFINITY),
        ):
            with self.subTest(spelling=spelling):
                self.assertEqual(parse_seconds(spelling), seconds)

    def test_a_duration_that_cannot_be_read_fails_loudly(self):
        for spelling in ("", "soon", "30 parsecs", "-5", "s30"):
            with self.subTest(spelling=spelling):
                with self.assertRaises(UnparseableUnitValue):
                    parse_seconds(spelling)
        text = self.with_line("RestartSec", "soon")
        with self.assertRaises(UnparseableUnitValue):
            retry_faults(text)

    def test_a_start_limit_interval_that_is_not_finite_is_refused_naming_its_line(self):
        for interval in ("0", "0s", "infinity"):
            with self.subTest(interval=interval):
                text = self.with_line("StartLimitIntervalSec", interval)
                faults = retry_faults(text)
                self.assertEqual(len(faults), 1, faults)
                self.assertIn(f"`StartLimitIntervalSec={interval}` is not finite", faults[0])
        # A hung start with no timeout never fails, so it is never retried or counted.
        for timeout in ("0", "infinity"):
            with self.subTest(timeout=timeout):
                faults = retry_faults(self.with_line("TimeoutStartSec", timeout))
                self.assertEqual(len(faults), 1, faults)
                self.assertIn(f"`TimeoutStartSec={timeout}` is not finite", faults[0])

    def test_a_missing_start_limit_interval_or_start_timeout_is_refused(self):
        for directive in ("StartLimitIntervalSec", "TimeoutStartSec"):
            with self.subTest(directive=directive):
                faults = retry_faults(self.without_line(directive))
                self.assertEqual(len(faults), 1, faults)
                self.assertIn(f"no finite `{directive}=`", faults[0])

    def test_a_start_limit_burst_under_three_is_refused_naming_its_line(self):
        for burst in ("2", "1", "0"):
            with self.subTest(burst=burst):
                text = self.with_line("StartLimitBurst", burst)
                faults = retry_faults(text)
                self.assertEqual(len(faults), 1, faults)
                self.assertIn(f"`StartLimitBurst={burst}` is under 3", faults[0])

    def test_a_start_limit_burst_over_the_cap_is_refused_naming_its_line(self):
        for burst in ("11", "31", "1000"):
            with self.subTest(burst=burst):
                faults = retry_faults(self.with_line("StartLimitBurst", burst))
                self.assertEqual(len(faults), 1, faults)
                self.assertIn(
                    f"`StartLimitBurst={burst}` is over {MAXIMUM_START_LIMIT_BURST}", faults[0]
                )

    def test_a_start_limit_that_can_never_trip_is_refused_naming_its_lines(self):
        # A start that hangs runs to its timeout, then waits one restart pause, so
        # the burst-th start is (burst - 1) x (timeout + pause) after the first.
        # The 600s timeout is the template's own; the first case is the old
        # fifteen-minute limit, which a hung start never reached.
        for burst, pause, interval in (
            ("5", "30s", "900"),
            ("5", "30s", "2520"),
            ("5", "30s", "2519"),
            ("5", "5min", "3600"),
        ):
            with self.subTest(burst=burst, pause=pause, interval=interval):
                text = self.with_line("StartLimitBurst", burst)
                text = text.replace("RestartSec=30s", f"RestartSec={pause}")
                text = text.replace(
                    "StartLimitIntervalSec=3600", f"StartLimitIntervalSec={interval}"
                )
                faults = retry_faults(text)
                self.assertEqual(len(faults), 1, faults)
                self.assertIn("can never trip", faults[0])
                self.assertIn(f"`StartLimitBurst={burst}`", faults[0])
                self.assertIn(f"`RestartSec={pause}`", faults[0])
                self.assertIn("`TimeoutStartSec=600`", faults[0])
                self.assertIn(f"`StartLimitIntervalSec={interval}`", faults[0])

    def test_a_start_limit_that_trips_inside_its_interval_is_accepted(self):
        for burst, pause, interval in (
            ("5", "30s", "3600"),
            ("5", "30s", "2521"),
            ("3", "30s", "1261"),
            ("6", "30s", "3151"),
        ):
            with self.subTest(burst=burst, pause=pause, interval=interval):
                text = self.with_line("StartLimitBurst", burst)
                text = text.replace(
                    "StartLimitIntervalSec=3600", f"StartLimitIntervalSec={interval}"
                )
                self.assertEqual(retry_faults(text), [])

    def test_the_trip_relation_is_not_reported_on_top_of_a_missing_or_disabled_value(self):
        # Each of these already has its own fault; the relation needs all
        # three values and would only repeat the same cause.
        for text in (
            self.without_line("RestartSec"),
            self.without_line("TimeoutStartSec"),
            self.with_line("TimeoutStartSec", "infinity"),
            self.without_line("StartLimitIntervalSec"),
            self.without_line("StartLimitBurst"),
            self.with_line("StartLimitIntervalSec", "0"),
            self.with_line("StartLimitIntervalSec", "infinity"),
            self.with_line("StartLimitBurst", "0"),
        ):
            with self.subTest(text=text):
                for fault in retry_faults(text):
                    self.assertNotIn("can never trip", fault)

    def test_a_missing_start_limit_burst_is_refused(self):
        faults = retry_faults(self.without_line("StartLimitBurst"))
        self.assertEqual(len(faults), 1, faults)
        self.assertIn("no `StartLimitBurst=`", faults[0])

    def test_a_start_limit_burst_that_is_not_a_number_fails_loudly(self):
        text = self.with_line("StartLimitBurst", "many")
        with self.assertRaises(UnparseableUnitValue):
            retry_faults(text)

    def test_a_start_limit_in_the_wrong_section_does_not_count(self):
        text = self.without_line("StartLimitBurst").replace(
            "[Install]", "StartLimitBurst=5\n\n[Install]"
        )
        faults = retry_faults(text)
        self.assertEqual(len(faults), 1, faults)
        self.assertIn("no `StartLimitBurst=`", faults[0])

    def test_no_committed_instance_drop_in_sets_a_retry_directive(self):
        drop_ins = sorted(HETZNER.glob("*/systemd/*.override.conf"))
        self.assertGreaterEqual(
            len(drop_ins),
            3,
            f"the glob found {drop_ins}: edge, monitoring and nextcloud1 are committed",
        )
        for drop_in in drop_ins:
            with self.subTest(drop_in=str(drop_in.relative_to(HETZNER))):
                self.assertEqual(
                    drop_in_retry_faults(drop_in.read_text(encoding="utf-8")),
                    [],
                    f"{drop_in} would silently undo the template's retry bound for one stack",
                )

    def test_a_drop_in_that_sets_a_retry_directive_is_refused_naming_its_line(self):
        for section, line in (
            ("Service", "Restart=no"),
            ("Service", "Restart="),
            ("Service", "RestartSec=1"),
            ("Unit", "StartLimitIntervalSec=0"),
            ("Unit", "StartLimitBurst=1"),
            ("Service", "StartLimitBurst=1"),
        ):
            with self.subTest(section=section, line=line):
                faults = drop_in_retry_faults(f"[{section}]\nExecStart=\n{line}\n")
                self.assertEqual(len(faults), 1, faults)
                self.assertIn(f"`{line}`", faults[0])

    def test_a_drop_in_with_no_retry_directive_is_accepted(self):
        self.assertEqual(
            drop_in_retry_faults("[Service]\nExecStart=\nExecStart=/bin/true\n# Restart=no\n"), []
        )


class StackNameScanTests(unittest.TestCase):
    """The scan's failure direction, against shapes this repository does not hold.
    A pattern that quietly stopped matching would leave the `ContractReachTests` assertions true and empty, the same vacuous
    pass the Compose parser raises rather than returns.
    """

    def names(self, text: str) -> set[str]:
        return {match.group(1) for pattern in STACK_MENTIONS for match in pattern.finditer(text)}

    def test_the_scan_applies_the_deploy_wrappers_own_stack_name_rule(self):
        """The fragment is sliced off `bd.STACK_NAME`, so it has to still fit it."""
        self.assertEqual(rf"\A{STACK_NAME_FRAGMENT}\Z", bd.STACK_NAME.pattern)

    def test_each_shape_that_names_an_instance_is_read(self):
        for text, expected in (
            ("systemctl restart branchleft-compose@cache", "cache"),
            ("branchleft-compose@cache.service.d/override.conf", "cache"),
            ("WorkingDirectory=/opt/branchleft/cache", "cache"),
            ("EnvironmentFile=/etc/branchleft/cache.env", "cache"),
            ("EnvironmentFile=/etc/branchleft/cache.image.env", "cache"),
            ("ssh-ed25519 AAAA branchleft-slot:cache", "cache"),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.names(text), {expected})

    def test_a_placeholder_is_not_read_as_an_instance(self):
        """The spellings the template, the wrapper and the prose all use."""
        for text in (
            "branchleft-compose@.service",
            "branchleft-compose@%i",
            "branchleft-compose@<stack>",
            "branchleft-compose@${stack}",
            "branchleft-compose@{stack}",
            "WorkingDirectory=/opt/branchleft/%i",
            "EnvironmentFile=-/etc/branchleft/%i.env",
            "/etc/branchleft/<stack>.env",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.names(text), set())

    def test_the_slot_register_directory_is_not_read_as_a_stack(self):
        """`deploy-slots` is a well-formed stack name and is not a stack."""
        self.assertEqual(self.names("/etc/branchleft/deploy-slots/blog.pub"), set())

    def test_a_name_the_deploy_wrapper_would_refuse_is_not_read_as_one(self):
        """Pinned against today's rule, and meant to fail if that rule widens.
        The fragment tracks `bd.STACK_NAME`, so a widened rule widens the scan and fails here. That is the wanted direction:
        a new character class in unit names is a decision about what a stack may be called.
        """
        self.assertEqual(self.names("branchleft-compose@Cache"), set())


class ContractReachTests(unittest.TestCase):
    """Which instances of the template the contract above reads, and which not.
    The assertions above say something about a file that was read; these say which files there are to read, because a glob
    reports nothing about the stacks it misses, and a reader cannot tell "checked and correct" from "never looked at".
    """

    def test_the_two_sets_are_disjoint(self):
        """A stack is read here or it is not; there is no third state to hold."""
        overlap = CONTRACT_COVERS & set(CONTRACT_DOES_NOT_REACH)
        self.assertFalse(overlap, f"registered on both sides of the boundary: {sorted(overlap)}")

    def test_a_stack_the_contract_does_not_reach_has_no_compose_file_here(self):
        """The register is a claim about the tree, so the tree is what settles it."""
        committed = set(stack_compose_files())
        for stack in sorted(CONTRACT_DOES_NOT_REACH):
            with self.subTest(stack=stack):
                self.assertNotIn(
                    stack,
                    committed,
                    f"{stack} is registered as owned by another repository, but this "
                    "one now commits a Compose file for it. Move it into "
                    "EXPECTED_SERVICES, deciding each service's health signal as you "
                    "do -- it is covered now, and the register says it is not.",
                )

    def test_every_registered_stack_is_a_name_the_deploy_wrapper_accepts(self):
        """A name the wrapper refuses is not an instance the template ever starts."""
        for stack in sorted(CONTRACT_COVERS | set(CONTRACT_DOES_NOT_REACH)):
            with self.subTest(stack=stack):
                self.assertRegex(stack, bd.STACK_NAME)

    def test_every_out_of_reach_stack_names_the_repository_that_owns_it(self):
        """An entry saying only "somewhere else" records the state being fixed.
        The owning repository is the one actionable thing in such an entry: it is where to learn whether the stack declares a health
        signal, which this module cannot answer.
        """
        for stack, owner in CONTRACT_DOES_NOT_REACH.items():
            with self.subTest(stack=stack):
                self.assertIn(
                    "branchLeft/",
                    owner,
                    f"{stack} is registered as out of reach without naming the "
                    "repository that owns its Compose file.",
                )

    def test_no_stack_this_repository_names_is_left_unclassified(self):
        classified = CONTRACT_COVERS | set(CONTRACT_DOES_NOT_REACH)
        for stack, where in sorted(stacks_named_in_this_repository().items()):
            with self.subTest(stack=stack):
                self.assertIn(
                    stack,
                    classified,
                    f"{sorted(where)} name the instance branchleft-compose@{stack}, "
                    "which is in neither register. Add it to EXPECTED_SERVICES if its "
                    "Compose file is committed here -- deciding each service's health "
                    "signal as you do -- or to CONTRACT_DOES_NOT_REACH naming the "
                    "repository that owns it, which records that nothing here sees "
                    "whether it declares one.",
                )

    def test_the_scan_still_sees_both_sides_of_the_boundary(self):
        """Otherwise the assertion above passes over an empty scan.

        Full reasoning: `test_compose_unit_contract.md`.
        """
        found = set(stacks_named_in_this_repository())
        self.assertLessEqual(
            CONTRACT_COVERS,
            found,
            "the scan no longer finds the stacks this repository commits, so it "
            "would read an unregistered one as absent rather than as new.",
        )
        self.assertTrue(
            found & set(CONTRACT_DOES_NOT_REACH),
            "the scan finds no stack from outside this repository, so it can no "
            "longer tell the two sides of the boundary apart.",
        )

    def test_a_profile_directory_is_a_covered_stack_of_a_covered_instance(self):
        for directory, instance in PROFILE_DIRECTORIES.items():
            with self.subTest(directory=directory):
                self.assertIn(directory, CONTRACT_COVERS)
                self.assertIn(instance, CONTRACT_COVERS)
                self.assertNotEqual(directory, instance)

    def test_the_unit_template_states_its_own_reach(self):
        """A reader of the unit file sees `%i` and cannot tell what checked it."""
        template = (HETZNER / "provision" / "branchleft-compose@.service").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "test_compose_unit_contract.py",
            template,
            "the unit template no longer names the module holding its contract, so "
            "the trail from the file that starts the stacks to the file that checks "
            "them is broken.",
        )
        for stack in sorted(CONTRACT_COVERS):
            with self.subTest(stack=stack):
                self.assertRegex(
                    template,
                    rf"\b{re.escape(stack)}\b",
                    f"the unit template does not name {stack}, so its comment "
                    "understates which instances the contract has actually read.",
                )

    def test_every_compose_file_committed_here_is_at_the_globbed_path(self):
        """The register claims no Compose file here, and the glob is one layout.
        `stack_compose_files()` matches `*/stack/compose.yml`. A Compose file committed one directory above that is read by no
        assertion here, and is still consistent with a register entry saying another repository owns the stack.
        """
        globbed = set(stack_compose_files().values())
        for path in sorted(HETZNER.rglob("compose.y*ml")):
            # Relative to the repository, never the absolute path: a checkout
            # under a directory named here -- `.worktrees` is the ordinary case
            # -- would otherwise match every path and skip the whole loop, which
            # passes silently and only in the checkout it was written in.
            relative = path.relative_to(REPOSITORY)
            if any(part in UNSCANNED_DIRECTORIES for part in relative.parts):
                continue
            with self.subTest(path=str(relative)):
                self.assertIn(
                    path,
                    globbed,
                    f"{relative} is a Compose file this repository "
                    "commits outside `<stack>/stack/compose.yml`, so nothing in this "
                    "module reads it and no register accounts for it. Move it onto "
                    "that path, or widen the glob and EXPECTED_SERVICES together.",
                )

    def test_the_deploy_documentation_points_at_the_registers_and_holds_no_copy(self):
        """The registers are the one list of instances, and the README says where they are.
        A table of instances in the README would be a hand-edited second copy that goes stale unmentioned; the registers already
        say, per instance, whether this module reads it and who owns its Compose file when it does not.
        """
        readme = HETZNER / "README.md"
        self.assertEqual([], documented_instance_rows(readme), "a copy of the registers")
        text = readme.read_text(encoding="utf-8")
        for register in ("expected_services/", "CONTRACT_DOES_NOT_REACH"):
            with self.subTest(register=register):
                self.assertIn(register, text)

    def test_a_table_row_that_names_an_instance_is_found(self):
        with tempfile.TemporaryDirectory() as directory:
            readme = pathlib.Path(directory, "README.md")
            readme.write_text(
                "| Instance | Read |\n| --- | --- |\n| `branchleft-compose@edge` | yes |\n"
                "Prose about `branchleft-compose@edge` is not a row.\n",
                encoding="utf-8",
            )
            self.assertEqual(["edge"], documented_instance_rows(readme))

    def test_the_scan_surface_accounts_for_every_file_type_in_the_tree(self):
        """A suffix in neither set is a file type the scan silently cannot see.
        Both sets are hand-written, so the cheapest way to pass a newly-failing scan is to drop the suffix that found the stack,
        and the cheapest way to hide a file type is to add it to neither set.
        """
        for suffix in sorted({path.suffix for path in walked_files()}):
            with self.subTest(suffix=suffix or "(no extension)"):
                self.assertIn(
                    suffix,
                    SCANNED_SUFFIXES | set(UNSCANNED_SUFFIXES),
                    f"{suffix or 'files with no extension'} appear in this repository "
                    "and the scan neither reads them nor excuses them. Add the suffix "
                    "to SCANNED_SUFFIXES, or to UNSCANNED_SUFFIXES with why that file "
                    "type holds no text anybody authored.",
                )

    def test_the_walk_still_descends_into_everything_authored_here(self):
        """Membership is pinned: a pruned directory is invisible to every test above.
        Adding a directory this repository does write (mail, scripts, a stack directory) is a one-word edit that removes it from
        the scan with nothing else failing, which is the drift this module exists to refuse.
        """
        self.assertEqual(
            set(UNSCANNED_DIRECTORIES),
            {".git", ".worktrees", "node_modules"},
            "UNSCANNED_DIRECTORIES is not a list to add to. A directory named here is "
            "read by nothing in this module, so pruning one that holds authored "
            "configuration needs its own decision rather than a dict key.",
        )


if __name__ == "__main__":
    unittest.main()
