"""Place or rotate a host's private inputs file from the values the host already holds.

Run on the host, as root. It never prints a value and takes none as an argument; what it reads,
writes and refuses is described in ansible/tools/README.md."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import secrets
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, NoReturn, TextIO

CONFIG_DIR: Final = "/etc/branchleft"
# Where a tenant's stack lives and which program claims its uid: the tenant_compose role's own
# constants (vars/main.yml), held to them by a test. The program is called with one argument.
STACK_ROOT: Final = "/opt/branchleft"
VOLUME_PROGRAM: Final = "/root/platform-provision/provision_tenant_volume.py"
CLAIMS_TIMEOUT_SECONDS: Final = 30
# The shapes the role's module accepts, so a claim that it would refuse never names a path.
SLUG_PATTERN: Final = re.compile(r"[a-z]([a-z0-9-]*[a-z0-9])?")
SLUG_MAX_LENGTH: Final = 26
CLAIM_PATTERN: Final = re.compile(r"([a-z][a-z0-9-]*)=([0-9]+)")
SPOOL_SLUG: Final = "mail-spool"
UID_RANGE: Final = range(30000, 31000)
DEST_NAME: Final = "host-inputs.json"
# Every directory above the file, root first: the loader's own list, held to it by a test.
ANCESTORS: Final[tuple[str, ...]] = ("/", "/etc", "/etc/branchleft")
ROOT_UID: Final = 0
ROOT_GID: Final = 0
FILE_MODE: Final = 0o600
MAX_BYTES: Final = 1 << 20

ENV: Final = "env"
WHOLE: Final = "whole"
RECIPIENTS: Final = "recipients"
STACKS: Final = "stacks"
STACKS_KEY: Final = "tenant_compose_stacks"
# Typed only: the slots have no live file, so the hand install never held them.
SLOTS: Final = "slots"
# Typed only: a value that exists nowhere on the host, such as the CI jump account's name, which is
# held out of the repository. It is asked for hidden and written like any typed input.
TYPED: Final = "typed"
# Typed only, as a list of IPv4 addresses or /24 to /32 ranges on one line, separated by spaces:
# the source addresses a tenant entry point accepts. The role refuses any other shape, so the tool
# does too.
ADDRESSES: Final = "addresses"
# Typed only, checked before anything is written: one ssh-ed25519 public key line, with no
# options and no comment, and one IPv4 address.
KEYLINE: Final = "keyline"
IPV4: Final = "ipv4"
# Typed only, as a list of tenant slugs on one line, separated by spaces: the tenants whose grants
# the db1_grants role keeps. Each token must match the slug rule and the length limit; no
# duplicates.
SLUGS: Final = "slugs"
SLOT_ADOPT: Final = "adopt"

type Value = str | Sequence[str] | Sequence[Mapping[str, str | int | bool]]


@dataclass(frozen=True)
class Source:
    """Where the hand install left one input: a NAME=value line, a whole file, or tenants."""

    kind: str
    filename: str
    name: str = ""


def _env(filename: str, name: str) -> Source:
    return Source(ENV, filename, name)


# The hosts this tool seeds, each with its row of the loader (host_inputs_required_by_host).
HOSTS: Final[dict[str, tuple[str, ...]]] = {
    "edge1": (
        "monitoring_stack_smtp_username",
        "monitoring_stack_smtp_password",
        "monitoring_stack_healthchecks_ping_url",
        "monitoring_stack_alert_recipient_email",
        "monitoring_stack_mailhost_ping_url",
        "monitoring_stack_grafana_admin_password",
        "monitoring_stack_snds_data_url",
        "ntfy_pager_pager_token",
        "ntfy_pager_watcher_token",
        "ntfy_pager_owner_password_hash",
        "ntfy_pager_machine_password_hash",
        "ntfy_pager_mx1_token",
        "ci_jump_user",
    ),
    "edget": ("ci_jump_user", "ci_jump_spool_user"),
    "demo1": ("broker_deploy_owner_due_diligence_email", "export_bundler_controller_key"),
    "ops1": (
        "backup_worker_db_host",
        "backup_worker_db_user",
        "backup_worker_db_password",
        "backup_worker_db_ca_pem",
        "backup_worker_bucket",
        "backup_worker_s3_endpoint",
        "backup_worker_s3_region",
        "backup_worker_s3_access_key_id",
        "backup_worker_s3_secret_access_key",
        "backup_worker_tenants",
        "backup_restore_state_copy_recipient",
        "backup_restore_state_copy_dest_access_key_id",
        "backup_restore_state_copy_estate_bucket",
        "backup_restore_state_copy_estate_endpoint",
        "backup_restore_state_copy_estate_region",
        "backup_restore_state_copy_estate_access_key_id",
        "backup_restore_state_copy_tenant_bucket",
        "backup_restore_state_copy_tenant_endpoint",
        "backup_restore_state_copy_tenant_region",
        "backup_restore_state_copy_tenant_access_key_id",
        "control_plane_portal_support_smtp_password",
        "control_plane_trial_invitees",
        "control_plane_identity_owner_login",
        "control_plane_portal_alpha_owner_subject",
        "provisioning_controller_host_edge1_jump_user",
        "provisioning_controller_host_edget_jump_user",
        "provisioning_controller_host_demo_tenant_owner_email",
        "ring_controller_host_ledger_writer_key",
        "binlog_pull_db_host",
        "binlog_pull_db_user",
        "binlog_pull_db_ca_pem",
        "control_plane_frontdoor_problem_email",
        "mail_collector_complaints_url",
        "mail_collector_complaints_sweego_host",
    ),
    "app1": (
        "website_app1_smtp_host",
        "website_app1_smtp_port",
        "website_app1_smtp_user",
        "website_app1_smtp_password",
        "deploy_slot_keys_slots",
        "wedding_website_app1_mail_from",
        "wedding_website_app1_contact_email",
        "wedding_website_app1_smtp_password",
        "wedding_website_app1_s3_access_key_id",
        "wedding_website_app1_s3_secret_access_key",
        "wedding_website_app1_gate_secret",
        "wedding_website_app1_legacy_auth_secret",
    ),
    "appt1": ("tenant_entry_key", "tenant_entry_from", "tenant_entry_bind_address"),
    # db1 has no live file the hand install left: its three inputs are typed once with --host db1
    # (the file is created by the fill) or with --set on a later rotation.
    "db1": (
        "db1_stack_exporter_password",
        "db1_grants_tenants",
        "db1_grants_ops1_host",
    ),
    "dbt1": (
        "db_t1_tenant_entry_controller_key",
        "db_t1_tenant_entry_controller_address",
    ),
    # The mail host's one input is typed: the publish-only ntfy token has no live file on mx1, and
    # the same value is the edge1 input above.
    "mx1": ("mx1_abuse_page_token",),
}

# Inputs the tool can read live although no host's row holds them yet. The tenant stacks are for
# the tenant ring's app host, which the loader does not have a row for yet; until a row names the
# key, `--host` never seeds it and `--set` refuses it. A test fails once a row holds a key that is
# still listed here, so the list only shrinks.
NOT_YET_ROUTED: Final = frozenset({STACKS_KEY})

# Optional inputs (host_inputs_optional_by_host) that the fill never asks for: each is added on
# its own with --set once the owner turns its role on, and a file without it is complete.
SET_ONLY: Final = frozenset(
    {
        "export_bundler_controller_key",
        "control_plane_trial_invitees",
        "provisioning_controller_host_edge1_jump_user",
        "provisioning_controller_host_edget_jump_user",
        "provisioning_controller_host_demo_tenant_owner_email",
        "ring_controller_host_ledger_writer_key",
        "binlog_pull_db_host",
        "binlog_pull_db_user",
        "binlog_pull_db_ca_pem",
        "control_plane_identity_owner_login",
        "control_plane_portal_alpha_owner_subject",
        "wedding_website_app1_mail_from",
        "wedding_website_app1_contact_email",
        "wedding_website_app1_smtp_password",
        "wedding_website_app1_s3_access_key_id",
        "wedding_website_app1_s3_secret_access_key",
        "wedding_website_app1_gate_secret",
        "wedding_website_app1_legacy_auth_secret",
        "control_plane_frontdoor_problem_email",
        "mail_collector_complaints_url",
        "mail_collector_complaints_sweego_host",
    }
)

# The one table of live homes, by input: the files are in CONFIG_DIR and are tried in order. The
# pager keys look in the pager's own file first (the unit loads it later, so it wins), then in
# monitoring.env, where the hand runbook put them before the role wrote the pager's file.
SOURCES: Final[dict[str, tuple[Source, ...]]] = {
    "monitoring_stack_smtp_username": (_env("monitoring.env", "SMTP_USERNAME"),),
    "monitoring_stack_smtp_password": (_env("monitoring.env", "SMTP_PASSWORD"),),
    "monitoring_stack_healthchecks_ping_url": (_env("monitoring.env", "HEALTHCHECKS_PING_URL"),),
    "monitoring_stack_alert_recipient_email": (_env("monitoring.env", "ALERT_RECIPIENT_EMAIL"),),
    "monitoring_stack_mailhost_ping_url": (_env("monitoring.env", "MAILHOST_PING_URL"),),
    "monitoring_stack_grafana_admin_password": (_env("monitoring.env", "GRAFANA_ADMIN_PASSWORD"),),
    "monitoring_stack_snds_data_url": (_env("monitoring.env", "SNDS_DATA_URL"),),
    "ntfy_pager_pager_token": (
        _env("ntfy-pager.env", "NTFY_PAGER_TOKEN"),
        _env("monitoring.env", "NTFY_PAGER_TOKEN"),
    ),
    "ntfy_pager_watcher_token": (
        _env("ntfy-pager.env", "NTFY_WATCHER_TOKEN"),
        _env("monitoring.env", "NTFY_WATCHER_TOKEN"),
    ),
    "ntfy_pager_owner_password_hash": (
        _env("ntfy-pager.env", "NTFY_OWNER_PASSWORD_HASH"),
        _env("monitoring.env", "NTFY_OWNER_PASSWORD_HASH"),
    ),
    "ntfy_pager_machine_password_hash": (
        _env("ntfy-pager.env", "NTFY_MACHINE_PASSWORD_HASH"),
        _env("monitoring.env", "NTFY_MACHINE_PASSWORD_HASH"),
    ),
    "backup_worker_db_host": (_env("backup-worker.env", "BACKUP_WORKER_DB_HOST"),),
    "backup_worker_db_user": (_env("backup-worker.env", "BACKUP_WORKER_MYSQL_USER"),),
    "backup_worker_db_password": (_env("backup-worker.env", "DB_DUMP_MYSQL_PWD"),),
    "backup_worker_db_ca_pem": (Source(WHOLE, "db1-ca.pem"),),
    "backup_worker_bucket": (_env("backup-worker.env", "BACKUP_WORKER_COPY_PRIMARY_BUCKET"),),
    "backup_worker_s3_endpoint": (
        _env("backup-worker.env", "BACKUP_WORKER_COPY_PRIMARY_ENDPOINT"),
    ),
    "backup_worker_s3_region": (_env("backup-worker.env", "BACKUP_WORKER_COPY_PRIMARY_REGION"),),
    "backup_worker_s3_access_key_id": (
        _env("backup-worker.env", "BACKUP_WORKER_COPY_PRIMARY_ACCESS_KEY_ID"),
    ),
    "backup_worker_s3_secret_access_key": (
        _env("backup-worker.env", "BACKUP_WORKER_COPY_PRIMARY_SECRET_ACCESS_KEY"),
    ),
    "backup_worker_tenants": (Source(RECIPIENTS, "backup-worker-recipients"),),
    "backup_restore_state_copy_recipient": (_env("state-copy.env", "STATE_COPY_RECIPIENT"),),
    "backup_restore_state_copy_dest_access_key_id": (
        _env("state-copy.env", "STATE_COPY_DEST_ACCESS_KEY_ID"),
    ),
    "backup_restore_state_copy_estate_bucket": (
        _env("state-copy.env", "STATE_COPY_ESTATE_BUCKET"),
    ),
    "backup_restore_state_copy_estate_endpoint": (
        _env("state-copy.env", "STATE_COPY_ESTATE_ENDPOINT"),
    ),
    "backup_restore_state_copy_estate_region": (
        _env("state-copy.env", "STATE_COPY_ESTATE_REGION"),
    ),
    "backup_restore_state_copy_estate_access_key_id": (
        _env("state-copy.env", "STATE_COPY_ESTATE_ACCESS_KEY_ID"),
    ),
    "backup_restore_state_copy_tenant_bucket": (
        _env("state-copy.env", "STATE_COPY_TENANT_BUCKET"),
    ),
    "backup_restore_state_copy_tenant_endpoint": (
        _env("state-copy.env", "STATE_COPY_TENANT_ENDPOINT"),
    ),
    "backup_restore_state_copy_tenant_region": (
        _env("state-copy.env", "STATE_COPY_TENANT_REGION"),
    ),
    "backup_restore_state_copy_tenant_access_key_id": (
        _env("state-copy.env", "STATE_COPY_TENANT_ACCESS_KEY_ID"),
    ),
    "control_plane_portal_support_smtp_password": (Source(TYPED, ""),),
    "control_plane_trial_invitees": (Source(TYPED, ""),),
    # The owner's sign-in login, granted the owner role by the identity reconciler. Typed once
    # with --set; empty or absent grants nothing.
    "control_plane_identity_owner_login": (Source(TYPED, ""),),
    # The sign-in subject of the alpha owner (PORTAL_ALPHA_OWNER_SUBJECT). Typed once with --set;
    # empty or absent allows nobody.
    "control_plane_portal_alpha_owner_subject": (Source(TYPED, ""),),
    "website_app1_smtp_host": (_env("website.env", "CONTACT_SMTP_HOST"),),
    "website_app1_smtp_port": (_env("website.env", "CONTACT_SMTP_PORT"),),
    "website_app1_smtp_user": (_env("website.env", "CONTACT_SMTP_USER"),),
    "website_app1_smtp_password": (_env("website.env", "CONTACT_SMTP_PASSWORD"),),
    # Not a file: the tenants the volume program lists, each with the three files its stack
    # has on the host. The source's filename is the program, for the notes.
    STACKS_KEY: (Source(STACKS, VOLUME_PROGRAM),),
    "deploy_slot_keys_slots": (Source(SLOTS, ""),),
    # The wedding site's own values: none has a live file, and each is typed once with --set.
    "wedding_website_app1_mail_from": (Source(TYPED, ""),),
    "wedding_website_app1_contact_email": (Source(TYPED, ""),),
    "wedding_website_app1_smtp_password": (Source(TYPED, ""),),
    "wedding_website_app1_s3_access_key_id": (Source(TYPED, ""),),
    "wedding_website_app1_s3_secret_access_key": (Source(TYPED, ""),),
    "wedding_website_app1_gate_secret": (Source(TYPED, ""),),
    "wedding_website_app1_legacy_auth_secret": (Source(TYPED, ""),),
    "ci_jump_user": (Source(TYPED, ""),),
    "ci_jump_spool_user": (Source(TYPED, ""),),
    "tenant_entry_key": (Source(KEYLINE, ""),),
    "tenant_entry_from": (Source(ADDRESSES, ""),),
    "tenant_entry_bind_address": (Source(IPV4, ""),),
    "db_t1_tenant_entry_controller_key": (Source(KEYLINE, ""),),
    "db_t1_tenant_entry_controller_address": (Source(IPV4, ""),),
    # Typed on mx1 and on edge1, the same value: the token is the mail host's credential and the
    # pager's server config must list it. It has no live file the role does not itself write.
    "ntfy_pager_mx1_token": (Source(TYPED, ""),),
    "mx1_abuse_page_token": (Source(TYPED, ""),),
    # The two jump account names of the provisioning controller: each exists on no live file, and
    # is typed once with --set (held out of the repository and of every log).
    "provisioning_controller_host_edge1_jump_user": (Source(TYPED, ""),),
    "provisioning_controller_host_edget_jump_user": (Source(TYPED, ""),),
    "provisioning_controller_host_demo_tenant_owner_email": (Source(TYPED, ""),),
    "broker_deploy_owner_due_diligence_email": (Source(TYPED, ""),),
    # ops1's public key for demo1's export route: one ssh-ed25519 line, typed once with --set.
    "export_bundler_controller_key": (Source(KEYLINE, ""),),
    # The ledger writer key: one hidden line, the access key id and the secret key split by a space.
    # Typed once with --set; the role writes it as the two-line file.
    "ring_controller_host_ledger_writer_key": (Source(TYPED, ""),),
    # The binlog pull's database host and account, typed once with --set once the owner turns the
    # role on; the CA certificate is a whole certificate, asked for with --set as the backup
    # copy's is.
    "binlog_pull_db_host": (Source(TYPED, ""),),
    "binlog_pull_db_user": (Source(TYPED, ""),),
    "binlog_pull_db_ca_pem": (Source(WHOLE, "dbt1-ca.pem"),),
    # The front door's problem-report address: one plain line, typed with --set. Optional; the fill
    # never asks for it.
    "control_plane_frontdoor_problem_email": (Source(TYPED, ""),),
    # The Sweego complaint path: the receiver's private drain URL and the Sweego relay host, set together
    # with --set. Optional; the fill never asks for them, and the role refuses one without the other.
    "mail_collector_complaints_url": (Source(TYPED, ""),),
    "mail_collector_complaints_sweego_host": (Source(TYPED, ""),),
    # db1's three inputs have no live file: the exporter's password is typed hidden, the tenant
    # slugs and the ops1 address are typed on one line each. Nothing here is read from the host.
    "db1_stack_exporter_password": (Source(TYPED, ""),),
    "db1_grants_tenants": (Source(SLUGS, ""),),
    "db1_grants_ops1_host": (Source(IPV4, ""),),
}

# Fixed texts. Nothing here ever holds a value: an error is a code, and a code is one of these.
MESSAGES: Final[dict[str, str]] = {
    "unknown-host": "this tool seeds edge1, edget, ops1, app1, appt1, dbt1, db1 or mx1 only",
    "not-root": "must run as root",
    "directory": "a directory above the file is not a real directory owned by root and closed",
    "exists": "the inputs file appeared meanwhile and was not overwritten",
    "no-file": "the inputs file does not exist; run without --set first",
    "bad-file": "the inputs file is not a regular root:root 0600 file",
    "bad-content": "the inputs file is not one JSON object with keys inside this host's row",
    "bad-key": "that name is not in this host's row",
    "no-value": "no value was given",
    "read-back": "the file was written but did not read back as written; inspect it",
    "no-stacks": "no tenant stacks could be read from the live files; nothing was changed",
    "stacks-dropped": (
        "a claimed tenant has no stack on the host, or a tenant the file holds would drop out; "
        "nothing was changed"
    ),
    "claims": "the volume program could not be run or did not list its claims",
}
REASONS: Final[dict[str, str]] = {
    "src-type": "not a regular file",
    "src-owner": "not owned by root",
    "src-writable": "writable by others",
}


class SeedError(Exception):
    """A refusal; its code names a fixed message."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class Context:
    """What the tool touches, so a test can stand a temporary directory in for the host."""

    config_dir: Path
    ancestors: tuple[Path, ...]
    euid: int
    root_uid: int
    root_gid: int
    ask_secret: Callable[[str], str]
    ask_path: Callable[[str], str]
    out: TextIO
    err: TextIO
    stack_root: Path
    list_claims: Callable[[], str]
    # Discards input typed ahead but not yet read, so the rest of a paste that was refused
    # cannot reach the shell. Production flushes the terminal; the default does nothing.
    flush_input: Callable[[], None] = lambda: None


# The one process this tool starts: the volume program, by its fixed path, with one fixed
# argument, no shell, no input and a clean environment. Its output is read and never printed, and
# it is run only when it is a regular file that root owns and nobody else can write.
def run_volume_program() -> str:
    try:
        info = os.lstat(VOLUME_PROGRAM)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != ROOT_UID or info.st_mode & 0o022:
            raise SeedError("claims")
        done = subprocess.run(  # noqa: S603
            [VOLUME_PROGRAM, "--list-claims"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=CLAIMS_TIMEOUT_SECONDS,
            check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
        )
        if done.returncode != 0:
            raise SeedError("claims")
        return done.stdout.decode("utf-8")
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SeedError("claims") from None


def flush_terminal_input() -> None:
    """Throws away what was typed or pasted ahead of the prompt, if input is a terminal."""
    try:
        import termios
    except ImportError:
        return
    # termios.error is not an OSError: a stdin that is not a terminal raises it from tcflush.
    with suppress(OSError, ValueError, termios.error):
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)


def production_context() -> Context:
    return Context(
        config_dir=Path(CONFIG_DIR),
        ancestors=tuple(Path(path) for path in ANCESTORS),
        euid=os.geteuid(),
        root_uid=ROOT_UID,
        root_gid=ROOT_GID,
        ask_secret=getpass.getpass,
        ask_path=input,
        flush_input=flush_terminal_input,
        out=sys.stdout,
        err=sys.stderr,
        stack_root=Path(STACK_ROOT),
        list_claims=run_volume_program,
    )


def parse_env(text: str) -> tuple[dict[str, str], set[str]]:
    """The NAME=value lines of a file, each value raw after the first equals sign.

    Returns the values and the names that appear on more than one line.
    """
    values: dict[str, str] = {}
    duplicates: set[str] = set()
    for line in text.split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        name, separator, value = line.partition("=")
        if not separator:
            continue
        if name in values:
            duplicates.add(name)
        values[name] = value
    return values, duplicates


def parse_tenant_line(line: str) -> dict[str, str] | None:
    slug, separator, recipient = line.partition(" ")
    if not separator or slug.split() != [slug] or recipient.split() != [recipient]:
        return None
    return {"slug": slug, "recipient": recipient}


def parse_recipients(text: str) -> list[dict[str, str]] | None:
    tenants: list[dict[str, str]] = []
    for line in text.split("\n"):
        if not line:
            continue
        tenant = parse_tenant_line(line)
        if tenant is None:
            return None
        tenants.append(tenant)
    return tenants


def parse_claims(text: str) -> list[tuple[str, int]] | None:
    """The slug=uid lines the volume program lists, or None when any line would be refused.

    A line the role's module would refuse never names a path here: the slug has its shape, the
    uid its range, and neither is repeated. The mail spool is not a tenant."""
    claims: list[tuple[str, int]] = []
    for line in text.split("\n"):
        if not line:
            continue
        match = CLAIM_PATTERN.fullmatch(line)
        if match is None:
            return None
        slug, uid = match.group(1), int(match.group(2))
        if (
            SLUG_PATTERN.fullmatch(slug) is None
            or len(slug) > SLUG_MAX_LENGTH
            or slug == SPOOL_SLUG
            or uid not in UID_RANGE
            or slug in [name for name, _ in claims]
            or uid in [number for _, number in claims]
        ):
            return None
        claims.append((slug, uid))
    return claims


def is_certificate(text: str) -> bool:
    return (
        "-----BEGIN CERTIFICATE-----" in text
        and "-----END CERTIFICATE-----" in text
        and "PRIVATE KEY" not in text
    )


# Open without following a link, then judge the file that was opened, not the name. A source
# may be closed to its group or not; no source may be writable by group or others. The inputs
# file itself must be exactly root:root 0600.
def read_file(ctx: Context, path: Path, exact: bool) -> str:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise SeedError("src-type")
        if info.st_uid != ctx.root_uid or (exact and info.st_gid != ctx.root_gid):
            raise SeedError("src-owner")
        if exact and stat.S_IMODE(info.st_mode) != FILE_MODE:
            raise SeedError("src-writable")
        if info.st_mode & 0o022:
            raise SeedError("src-writable")
        data = os.read(descriptor, MAX_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(data) > MAX_BYTES:
        raise SeedError("src-type")
    return data.decode("utf-8")


class Live:
    """The hand install's files, each read once; what cannot be used is noted by file and name."""

    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.problems: list[str] = []
        self._texts: dict[str, str | None] = {}
        self._broken: set[str] = set()
        self._envs: dict[str, tuple[dict[str, str], set[str]]] = {}
        self.seeded: list[str] = []
        self.skipped: list[str] = []

    def flag(self, note: str) -> None:
        if note not in self.problems:
            self.problems.append(note)

    def text(self, filename: str) -> str | None:
        return self.read_at(filename, self.ctx.config_dir / filename)

    def read_at(self, label: str, path: Path) -> str | None:
        """A file's text, or None when absent or unusable (an unusable one is noted by label)."""
        if label in self._texts:
            return self._texts[label]
        found: str | None = None
        try:
            found = read_file(self.ctx, path, exact=False)
        except FileNotFoundError:
            pass
        except SeedError as err:
            self._broken.add(label)
            self.flag(f"{label} ({REASONS[err.code]})")
        except (OSError, ValueError):
            self._broken.add(label)
            self.flag(f"{label} (link or unreadable)")
        self._texts[label] = found
        return found

    # Three states: found, absent (try the next place), unusable (stop; the owner is asked).
    def lookup(self, source: Source) -> tuple[str, Value | None]:
        if source.kind == STACKS:
            return self._stacks()
        text = self.text(source.filename)
        if text is None:
            return ("unusable" if source.filename in self._broken else "absent"), None
        if source.kind == ENV:
            return self._env_value(text, source)
        if not text.strip():
            return "absent", None
        if source.kind == WHOLE:
            if is_certificate(text):
                return "found", text
            self.flag(f"{source.filename} (not a certificate)")
            return "unusable", None
        tenants = parse_recipients(text)
        if tenants is None:
            self.flag(f"{source.filename} (malformed)")
            return "unusable", None
        return ("found", tenants) if tenants else ("absent", None)

    def _env_value(self, text: str, source: Source) -> tuple[str, Value | None]:
        if source.filename not in self._envs:
            self._envs[source.filename] = parse_env(text)
        values, duplicates = self._envs[source.filename]
        if source.name in duplicates:
            self.flag(f"{source.filename} {source.name} (duplicate)")
            return "unusable", None
        value = values.get(source.name, "")
        return ("found", value) if value.strip() else ("absent", None)

    # The tenants the volume program lists, each with the three files its stack has on the host, so
    # that what is seeded equals what is live. A claimed tenant with none of the three has no stack
    # on the host and is left out, by name in the report; with some of them, or any unusable or
    # empty one, nothing is guessed (unusable). The text of a file is never noted, only its label.
    def _stacks(self) -> tuple[str, Value | None]:
        try:
            claims = parse_claims(self.ctx.list_claims())
        except SeedError:
            self.flag("volume claims (the program could not be run)")
            return "unusable", None
        if claims is None:
            self.flag("volume claims (malformed)")
            return "unusable", None
        stacks: list[dict[str, str | int]] = []
        usable = True
        for slug, uid in claims:
            state, stack = self._stack(slug, uid)
            if state == "unusable":
                usable = False
            elif stack is None:
                self.skipped.append(slug)
            else:
                stacks.append(stack)
                self.seeded.append(slug)
        if not usable:
            return "unusable", None
        return ("found", stacks) if stacks else ("absent", None)

    def _stack(self, slug: str, uid: int) -> tuple[str, dict[str, str | int] | None]:
        directory = self.ctx.stack_root / slug
        place = self._directory_state(f"{slug} directory", directory)
        if place == "bad":
            return "unusable", None
        files = {
            "compose_text": (f"{slug} compose.yml", directory / "compose.yml"),
            "secrets_env_text": (f"{slug}.env", self.ctx.config_dir / f"{slug}.env"),
            "image_env_text": (f"{slug}.image.env", self.ctx.config_dir / f"{slug}.image.env"),
        }
        texts = {
            name: None if place == "absent" else self.read_at(label, path)
            for name, (label, path) in files.items()
        }
        if any(label in self._broken for label, _ in files.values()):
            return "unusable", None
        if all(text is None for text in texts.values()):
            return "absent", None
        if any(text is None for text in texts.values()):
            self.flag(f"{slug} (some of the stack's three files are missing)")
            return "unusable", None
        if any(not str(text).strip() for text in texts.values()):
            self.flag(f"{slug} (a stack file is empty)")
            return "unusable", None
        return "found", {"slug": slug, "uid": uid, **{n: str(t) for n, t in texts.items()}}

    def _directory_state(self, label: str, path: Path) -> str:
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return "absent"
        except OSError:
            self.flag(f"{label} (unreadable)")
            return "bad"
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != self.ctx.root_uid
            or info.st_mode & 0o022
        ):
            self.flag(f"{label} (not a real directory owned by root and closed)")
            return "bad"
        return "ok"


def ask_certificate(ctx: Context, key: str) -> Value | None:
    try:
        path = ctx.ask_path(f"{key}: path of the PEM file holding the CA certificate: ")
        text = read_file(ctx, Path(path.strip()), exact=False)
    except (EOFError, OSError, ValueError, SeedError):
        return None
    return text if is_certificate(text) else None


def ask_tenants(ctx: Context, key: str) -> Value | None:
    tenants: list[dict[str, str]] = []
    while True:
        prompt = f"{key}: tenant as 'slug recipient' ({len(tenants)} so far), empty line to end: "
        try:
            line = ctx.ask_secret(prompt)
        except (EOFError, OSError):
            return None
        if not line.strip():
            return tenants or None
        if PRIVATE_KEY_MARK in line:
            ctx.flush_input()
            print(
                "that line looks like a private key; nothing is written; run again.",
                file=ctx.err,
            )
            return None
        tenant = parse_tenant_line(line.strip())
        if tenant is None:
            print("that line is not 'slug recipient'; try again", file=ctx.err)
        else:
            tenants.append(tenant)


SLOT_KEY_TYPE: Final = "ssh-ed25519"
SLOT_KEY_BLOB: Final = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
PRIVATE_KEY_MARK: Final = "PRIVATE KEY"


def parse_slot_line(line: str) -> dict[str, str | bool] | None:
    """See seed_host_inputs.comments.md, block 1."""
    words = line.split()
    if len(words) < 3 or words[1] != SLOT_KEY_TYPE or not SLOT_KEY_BLOB.fullmatch(words[2]):
        return None
    adopt = len(words) > 3 and words[-1] == SLOT_ADOPT
    return {
        "stack": words[0],
        "public_key": f"{words[1]} {words[2]}",
        "adopt_existing": adopt,
    }


def ask_slots(ctx: Context, key: str) -> Value | None:
    """Slot lines until an empty one. A malformed line, a stack or key given twice, or a pasted
    private key refuses the whole list: nothing is written, pending input is discarded, and the
    line is never echoed."""
    slots: list[dict[str, str | bool]] = []
    while True:
        prompt = f"{key}: slot as 'stack public_key [adopt]' ({len(slots)} so far), "
        try:
            line = ctx.ask_secret(prompt + "empty line to end: ")
        except (EOFError, OSError):
            return None
        if not line.strip():
            return slots or None
        slot = None if PRIVATE_KEY_MARK in line else parse_slot_line(line.strip())
        repeats = slot is not None and any(
            kept["stack"] == slot["stack"] or kept["public_key"] == slot["public_key"]
            for kept in slots
        )
        if slot is None or repeats:
            ctx.flush_input()
            print("that line is not 'stack public_key [adopt]', or repeats one.", file=ctx.err)
            print("nothing is written; run again.", file=ctx.err)
            return None
        slots.append(slot)


ADDRESS_OCTET: Final = r"(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
SOURCE_ADDRESS: Final = re.compile(rf"{ADDRESS_OCTET}(\.{ADDRESS_OCTET}){{3}}(/(2[4-9]|3[0-2]))?")


def ask_addresses(ctx: Context, key: str) -> list[str] | None:
    """One line of source addresses, separated by spaces. Any token that is not an IPv4 address or
    a /24 to /32 range refuses the whole line, and the token is never printed."""
    try:
        line = ctx.ask_secret(f"{key}: source addresses, separated by spaces: ")
    except (EOFError, OSError):
        return None
    tokens = line.split()
    if not tokens or not all(SOURCE_ADDRESS.fullmatch(token) for token in tokens):
        ctx.flush_input()
        print(
            "that is not a list of IPv4 addresses or /24 to /32 ranges; nothing is written.",
            file=ctx.err,
        )
        return None
    return tokens


KEY_LINE_BODY: Final = r"AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}"
KEY_LINE: Final = re.compile(rf"ssh-ed25519 {KEY_LINE_BODY}")
SINGLE_ADDRESS: Final = re.compile(rf"{ADDRESS_OCTET}(\.{ADDRESS_OCTET}){{3}}")


def ask_checked(
    ctx: Context, key: str, prompt: str, pattern: re.Pattern[str], refusal: str
) -> str | None:
    """One hidden line, trimmed, that must match the pattern in full. A pasted private key, or a
    line that does not match, writes nothing and echoes nothing."""
    try:
        line = ctx.ask_secret(f"{key}: {prompt}")
    except (EOFError, OSError):
        return None
    text = line.strip()
    if PRIVATE_KEY_MARK in line or not pattern.fullmatch(text):
        ctx.flush_input()
        print(f"{refusal}; nothing is written.", file=ctx.err)
        return None
    return text


def ask_key_line(ctx: Context, key: str) -> str | None:
    return ask_checked(
        ctx,
        key,
        "one ssh-ed25519 public key line, no options and no comment: ",
        KEY_LINE,
        "that is not one ssh-ed25519 public key line",
    )


def ask_ipv4(ctx: Context, key: str) -> str | None:
    return ask_checked(
        ctx,
        key,
        "one IPv4 address: ",
        SINGLE_ADDRESS,
        "that is not one IPv4 address",
    )


def ask_slugs(ctx: Context, key: str) -> list[str] | None:
    """One line of tenant slugs, separated by spaces. Any token that does not match the slug rule,
    is too long, or repeats another refuses the whole line; the token is never printed."""
    try:
        line = ctx.ask_secret(f"{key}: tenant slugs, separated by spaces: ")
    except (EOFError, OSError):
        return None
    tokens = line.split()
    valid = all(SLUG_PATTERN.fullmatch(token) and len(token) <= SLUG_MAX_LENGTH for token in tokens)
    if not tokens or not valid or len(set(tokens)) != len(tokens):
        ctx.flush_input()
        print(
            "that is not a list of distinct tenant slugs; nothing is written.",
            file=ctx.err,
        )
        return None
    return tokens


def ask_for(ctx: Context, key: str) -> Value | None:
    kind = SOURCES[key][0].kind
    if kind == WHOLE:
        return ask_certificate(ctx, key)
    if kind == SLUGS:
        return ask_slugs(ctx, key)
    if kind == RECIPIENTS:
        return ask_tenants(ctx, key)
    if kind == STACKS:
        return None
    if kind == SLOTS:
        return ask_slots(ctx, key)
    if kind == ADDRESSES:
        return ask_addresses(ctx, key)
    if kind == KEYLINE:
        return ask_key_line(ctx, key)
    if kind == IPV4:
        return ask_ipv4(ctx, key)
    try:
        answer = ctx.ask_secret(f"{key}: ")
    except (EOFError, OSError):
        return None
    if not answer.strip() or "\n" in answer or "\r" in answer:
        return None
    return answer


@dataclass
class Collected:
    values: dict[str, Value]
    live: list[str]
    typed: list[str]
    missing: list[str]
    problems: list[str]
    seeded: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def collect(ctx: Context, host: str) -> Collected:
    live = Live(ctx)
    found: dict[str, Value] = {}
    from_live: list[str] = []
    pending: list[str] = []
    for key in HOSTS[host]:
        if key in SET_ONLY:
            continue
        for source in SOURCES[key]:
            if source.kind in (SLOTS, TYPED, SLUGS, ADDRESSES, KEYLINE, IPV4):
                break
            state, value = live.lookup(source)
            if state == "found" and value is not None:
                found[key] = value
                from_live.append(key)
                break
            if state == "unusable":
                break
        if key not in found:
            pending.append(key)
    typed: list[str] = []
    missing: list[str] = []
    for key in pending:
        answer = ask_for(ctx, key)
        if answer is None:
            missing.append(key)
        else:
            found[key] = answer
            typed.append(key)
    ordered = {key: found[key] for key in HOSTS[host] if key in found}
    return Collected(ordered, from_live, typed, missing, live.problems, live.seeded, live.skipped)


def check_ancestors(ctx: Context) -> None:
    for path in ctx.ancestors:
        info = os.lstat(path)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != ctx.root_uid or info.st_mode & 0o022:
            raise SeedError("directory")


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(descriptor, view) :]


# The file is built beside its destination under a name only this run knows, closed to root
# before a byte is written, then put in place in one step: a hard link when nothing may be
# overwritten (it fails if the destination exists), a rename when --replace says so. The read-back
# compares the whole document, so a wrong key, value, owner or mode is found here.
def install(ctx: Context, document: dict[str, Value], replace: bool) -> None:
    destination = ctx.config_dir / DEST_NAME
    temporary = ctx.config_dir / f".{DEST_NAME}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    data = (json.dumps(document, indent=2) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(temporary, flags, FILE_MODE)
    try:
        try:
            os.fchmod(descriptor, FILE_MODE)
            os.fchown(descriptor, ctx.root_uid, ctx.root_gid)
            write_all(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if replace:
            os.replace(temporary, destination)
        else:
            try:
                os.link(temporary, destination)
            except FileExistsError:
                raise SeedError("exists") from None
        fsync_directory(ctx.config_dir)
        read_back(ctx, destination, document)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(temporary)


def read_back(ctx: Context, destination: Path, document: dict[str, Value]) -> None:
    try:
        text = read_file(ctx, destination, exact=True)
        written = json.loads(text)
    except (OSError, ValueError, SeedError):
        raise SeedError("read-back") from None
    if written != document:
        raise SeedError("read-back")


def load_existing(ctx: Context, host: str) -> dict[str, Value]:
    try:
        text = read_file(ctx, ctx.config_dir / DEST_NAME, exact=True)
    except FileNotFoundError:
        raise SeedError("no-file") from None
    except (OSError, ValueError, SeedError):
        raise SeedError("bad-file") from None
    try:
        loaded = json.loads(text)
    except ValueError:
        raise SeedError("bad-content") from None
    if not isinstance(loaded, dict) or not set(loaded) <= set(HOSTS[host]):
        raise SeedError("bad-content")
    return {str(key): item for key, item in loaded.items()}


def names(listed: Sequence[str]) -> str:
    return ", ".join(listed) if listed else "none"


def run_fill(ctx: Context, host: str, replace: bool) -> int:
    destination = ctx.config_dir / DEST_NAME
    if not replace and os.path.lexists(destination):
        print(
            f"{destination} already exists; nothing read, nothing written. "
            "Run again with --replace to replace it.",
            file=ctx.out,
        )
        return 1
    collected = collect(ctx, host)
    print(f"seed_host_inputs: {host}", file=ctx.out)
    print(f"filled from live ({len(collected.live)}): {names(collected.live)}", file=ctx.out)
    print(f"typed ({len(collected.typed)}): {names(collected.typed)}", file=ctx.out)
    print(f"still missing ({len(collected.missing)}): {names(collected.missing)}", file=ctx.out)
    if collected.seeded or collected.skipped:
        print(
            f"tenant stacks seeded ({len(collected.seeded)}): {names(collected.seeded)}; "
            f"claimed with no stack on the host, left out ({len(collected.skipped)}): "
            f"{names(collected.skipped)}",
            file=ctx.out,
        )
    if collected.problems:
        notes = "; ".join(collected.problems)
        print(f"unusable live sources (treated as not found): {notes}", file=ctx.out)
    if collected.missing:
        print("nothing written; supply the missing keys and run again.", file=ctx.out)
        return 1
    install(ctx, collected.values, replace)
    print(f"written: {destination} (root:root 0600, {len(collected.values)} keys)", file=ctx.out)
    return 0


def size_of(value: Value) -> str:
    if isinstance(value, str):
        return f"{len(value.encode('utf-8'))} bytes"
    return f"{len(value)} entries"


# The stacks are read from the live files, never typed, and only this key changes: every other key
# of the existing file is carried over as it stands, so a key with no live source (one that was
# only ever typed) is neither asked for again nor dropped.
def known_slugs(existing: Value | None) -> list[str]:
    """The slugs the existing key names. Only a name of the slug's own shape is kept, so that a
    malformed entry of the file is never printed."""
    if not isinstance(existing, list):
        return []
    slugs: list[str] = []
    for entry in existing:
        slug = entry.get("slug") if isinstance(entry, dict) else None
        if isinstance(slug, str) and SLUG_PATTERN.fullmatch(slug) and len(slug) <= SLUG_MAX_LENGTH:
            slugs.append(slug)
    return slugs


# A write of the stacks never makes a tenant the role manages drop out: the role would stop
# delivering that tenant's files without a word. It is refused when a claimed tenant has no stack
# on the host (the fill leaves such a tenant out; a write over a file that exists does not), and
# when a slug the file already holds is not in the new list. Only slug names are printed.
def read_stacks(ctx: Context, existing: Value | None = None) -> Value:
    live = Live(ctx)
    state, value = live.lookup(SOURCES[STACKS_KEY][0])
    print(
        f"tenant stacks seeded ({len(live.seeded)}): {names(live.seeded)}; "
        f"claimed with no stack on the host, left out ({len(live.skipped)}): "
        f"{names(live.skipped)}",
        file=ctx.out,
    )
    if live.problems:
        print(f"unusable live sources: {'; '.join(live.problems)}", file=ctx.out)
    if state != "found" or value is None:
        raise SeedError("no-stacks")
    kept = set(live.seeded)
    dropped = [slug for slug in known_slugs(existing) if slug not in kept]
    if live.skipped or dropped:
        print(f"tenants that would drop out ({len(dropped)}): {names(dropped)}", file=ctx.out)
        raise SeedError("stacks-dropped")
    return value


def run_set(ctx: Context, host: str, key: str) -> int:
    if key not in HOSTS[host]:
        raise SeedError("bad-key")
    document = load_existing(ctx, host)
    if SOURCES[key][0].kind == STACKS:
        value: Value | None = read_stacks(ctx, document.get(key))
    else:
        value = ask_for(ctx, key)
    if value is None:
        raise SeedError("no-value")
    document[key] = value
    install(ctx, document, replace=True)
    destination = ctx.config_dir / DEST_NAME
    print(f"set {key} ({size_of(value)}) in {destination}", file=ctx.out)
    return 0


class QuietParser(argparse.ArgumentParser):
    """A parser whose errors never repeat an argument: one might be a value typed by mistake."""

    def __init__(self, stream: TextIO) -> None:
        super().__init__(
            prog="seed_host_inputs.py",
            description="Place or rotate the host's inputs file. Run on the host, as root.",
        )
        self.stream = stream

    def error(self, message: str) -> NoReturn:
        self.print_usage(self.stream)
        self.exit(2, "seed_host_inputs: unusable arguments (no value is ever an argument)\n")


def parse_args(argv: Sequence[str] | None, stream: TextIO) -> argparse.Namespace:
    parser = QuietParser(stream)
    parser.add_argument(
        "--host", required=True, help="edge1, edget, ops1, app1, appt1, dbt1, db1 or mx1"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--replace", action="store_true", help="replace an existing file")
    mode.add_argument("--set", dest="set_key", metavar="KEY", help="change one key, asked hidden")
    return parser.parse_args(argv)


def refuse_unless_ready(context: Context, host: str) -> None:
    if host not in HOSTS:
        raise SeedError("unknown-host")
    if context.euid != context.root_uid:
        raise SeedError("not-root")
    check_ancestors(context)


def main(argv: Sequence[str] | None = None, ctx: Context | None = None) -> int:
    context = ctx or production_context()
    args = parse_args(argv, context.err)
    try:
        refuse_unless_ready(context, args.host)
        if args.set_key is not None:
            return run_set(context, args.host, args.set_key)
        return run_fill(context, args.host, args.replace)
    except SeedError as err:
        print(f"seed_host_inputs: {MESSAGES.get(err.code, err.code)}", file=context.err)
        return 1
    except (OSError, ValueError) as err:
        print(f"seed_host_inputs: failed ({type(err).__name__})", file=context.err)
        return 1
    except KeyboardInterrupt:
        print("seed_host_inputs: interrupted", file=context.err)
        return 130


if __name__ == "__main__":
    sys.exit(main())
