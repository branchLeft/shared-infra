#!/usr/bin/python3 -I
"""Set up one tenant's slot, deploy key and host files on the app host, one step per request.

Run through sudo as the one forced command of the controller's key. The request is two words
in SSH_ORIGINAL_COMMAND, a verb and a slug, and a verb that needs more reads one JSON object
on stdin. Every step calls a program that already has its own rules; this file decides only
which step may run, for which slug, and in what order. The README ("What the program accepts")
holds the verbs, the order and the exit codes.
"""

import base64
import binascii
import contextlib
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import syslog
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from types import FrameType, ModuleType
from typing import IO, Final, NoReturn, Protocol, cast

SERVE_FLAG: Final = "--from-ssh"
MAX_PAYLOAD: Final = 64 * 1024
MAX_TEMPLATE: Final = 16 * 1024
MAX_SECRETS_FILE: Final = 64 * 1024
STEP_TIMEOUT_SECONDS: Final = 120
# A tenant image is about 341 MiB compressed (38 layers, amd64). At 20 Mbit/s that is about 143 s
# of transfer, so `prefetch` alone gets 540 s, under the 600 s the controller's transport accepts
# as a timeout. A pull stopped by this limit is run again and resumes its finished layers.
PREFETCH_TIMEOUT_SECONDS: Final = 540
# The import runs longer than a step: the program reads the whole bundle and writes every row.
IMPORT_TIMEOUT_SECONDS: Final = 30 * 60
# The stop of a program that did not finish: TERM, then KILL, then a proof that nothing is left.
IMPORT_STOP_SECONDS: Final = 60

# The tenant uid range is the volume program's own (TENANT_UID_MIN, TENANT_UID_MAX).
UID_MIN: Final = 30000
UID_MAX: Final = 30999
# The mail spool has one network for each uid from UID_MIN to here, and no more: a site's uid is its
# mail network's number. tests/unit holds this equal to tenant_mail_spool_slot_networks.
MAIL_SLOT_MAX: Final = 30063
# uids inside the tenant range that another role owns on the same host. demo-router runs as
# 30008 (demo1_build's health_router.py, ROUTER_UID), so a tenant must never be given it.
RESERVED_UIDS: Final = frozenset({30008})
# Four ports to a tenant: colour a, colour b, the health router, and port_front, reserved for the
# per-tenant front that the swap will later write (nothing listens on it yet).
PORT_BASE: Final = 40000
PORT_BLOCKS: Final = 250
PORT_BLOCK_SIZE: Final = 4

REQUEST_PATTERN: Final = re.compile(r"\A([a-z][a-z-]{0,31}) ([a-z0-9-]{1,26})\Z")
# The volume program's slug rule, at its length. The program stays the authority.
SLUG_PATTERN: Final = re.compile(r"\A[a-z]([a-z0-9-]{0,24}[a-z0-9])?\Z")
KEY_NAME_PATTERN: Final = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\Z")
CLAIM_LINE_PATTERN: Final = re.compile(r"\A([a-z][a-z0-9-]*)=([0-9]{1,6})\Z")
PUBLIC_KEY_PATTERN: Final = re.compile(r"\Assh-ed25519 [A-Za-z0-9+/]{68}( [ -~]{0,100})?\Z")
CONTAINER_ID_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")
DIGEST_PATTERN: Final = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
PRINTABLE_PATTERN: Final = re.compile(r"\A[ -~]+\Z")
# Owner name, site title and tagline go to the platform's script as argv: a value that starts with
# a dash would be read there as an option, so it is refused here.
OWNER_TEXT_PATTERN: Final = re.compile(r"\A(?!-)[ -~]+\Z")
# The site's title and tagline are the customer's own words: one line, in any script. Refused: a
# control character, a line or paragraph separator, a direction embedding, override or isolate, and
# half of a surrogate pair, which no argv can carry. The sign-up form's rule is the same or
# stricter, so a value it took is never refused here.
SITE_WORDS_PATTERN: Final = re.compile(
    r"\A(?!-)[^\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff]+\Z"
)
SITE_TITLE_LIMIT: Final = 120
TAGLINE_LIMIT: Final = 200
SITE_URL_PATTERN: Final = re.compile(r"\Ahttps://[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?\Z")
# The one image `status` and `prefetch` take on stdin: the tenant image, by digest and never by tag.
# The line is at most this long with its newline; a longer one is refused unread.
IMAGE_REFERENCE_PATTERN: Final = re.compile(
    r"\Aghcr\.io/branchleft/ghost-tenant@sha256:[0-9a-f]{64}\Z"
)
IMAGE_LINE_LIMIT: Final = 256

# What `stack` writes: one compose file, built here from the claim and a few checked parameters.
# The modes are tenant_compose's own, held equal by tests/unit/test_branchleft_tenant_entry.py.
COMPOSE_MODE: Final = 0o644
STACK_DIR_MODE: Final = 0o755
DETAIL_LIMIT: Final = 1000

# The parameters a `stack` request may carry, and what each may hold. Nothing else is read.
STACK_KEYS: Final = frozenset({"size", "mail", "environment"})
# A request that carries a pin or a compose text of its own is refused by name: the first pin
# comes only from branchleft-deploy (which verifies the attestation), and the host writes the stack.
PIN_KEYS: Final = frozenset({"image_env_text", "image_env", "image", "pin"})
COMPOSE_KEYS: Final = frozenset({"compose_text", "compose"})
ENV_KEY_PATTERN: Final = re.compile(r"\A[A-Za-z][A-Za-z0-9_]{0,99}\Z")
# The environment names the platform's renderer produces (render-core's contract file, vendored
# as tests/unit/contract/tenant-entry.json and held equal to this set by a test). A `stack` request
# may set these and no other: a name outside the set is refused as `field-environment`.
ENVIRONMENT_NAMES: Final = frozenset(
    {
        "BRANCHLEFT_ALLOW_LOCAL_STORAGE",
        "BRANCHLEFT_DEMO_SLUG",
        "VERDICT_HOST_INBOUND_PORT",
        "VERDICT_HOST_INBOUND_TLS",
        "adapters__sso__BreakGlassSSO__publicKey",
        "adapters__sso__BreakGlassSSO__supportIdentity",
        "adapters__sso__BreakGlassSSO__tenant",
        "adapters__sso__active",
        "adminToolbar__url",
        "announcementBar__url",
        "bulkEmail__mailgun__apiKey",
        "bulkEmail__mailgun__baseUrl",
        "bulkEmail__mailgun__domain",
        "client_sentry__disabled",
        "comments__url",
        "database__client",
        "database__connection__database",
        "database__connection__filename",
        "database__connection__host",
        "database__connection__password",
        "database__connection__port",
        "database__connection__ssl__rejectUnauthorized",
        "database__connection__user",
        "hostSettings__limits__limitSocialWeb__disabled",
        "hostSettings__limits__limitStripeConnect__disabled",
        "hostSettings__limits__members__max",
        "hostSettings__limits__staff__max",
        "hostSettings__settingsOverrides__codeinjection_foot",
        "hostSettings__settingsOverrides__codeinjection_head",
        "hostSettings__settingsOverrides__firstpromoter",
        "hostSettings__settingsOverrides__portal_signup_checkbox_required",
        "hostSettings__settingsOverrides__portal_signup_terms_html",
        "hostSettings__settingsOverrides__transistor",
        "logging__transports",
        "mail__from",
        "mail__options__auth__pass",
        "mail__options__auth__user",
        "mail__options__connectionTimeout",
        "mail__options__greetingTimeout",
        "mail__options__host",
        "mail__options__port",
        "mail__options__secure",
        "mail__options__socketTimeout",
        "mail__transport",
        "portal__url",
        "privacy__useGravatar",
        "privacy__useUpdateCheck",
        "security__allowWebhookInternalIPs",
        "sendWelcomeEmail",
        "signupForm__url",
        "sodoSearch__styles",
        "sodoSearch__url",
        "storage__files__accessKeyId",
        "storage__files__adapter",
        "storage__files__bucket",
        "storage__files__cdnUrl",
        "storage__files__endpoint",
        "storage__files__forcePathStyle",
        "storage__files__metricsTenant",
        "storage__files__metricsTextfilePath",
        "storage__files__multipartChunkSizeBytes",
        "storage__files__multipartUploadThresholdBytes",
        "storage__files__quarantinePath",
        "storage__files__region",
        "storage__files__secretAccessKey",
        "storage__files__staticFileURLPrefix",
        "storage__files__tenantPrefix",
        "storage__files__verdictSocketPath",
        "storage__files__verdictSource",
        "storage__files__wrappedConfig__accessKeyId",
        "storage__files__wrappedConfig__bucket",
        "storage__files__wrappedConfig__cdnUrl",
        "storage__files__wrappedConfig__endpoint",
        "storage__files__wrappedConfig__forcePathStyle",
        "storage__files__wrappedConfig__multipartChunkSizeBytes",
        "storage__files__wrappedConfig__multipartUploadThresholdBytes",
        "storage__files__wrappedConfig__region",
        "storage__files__wrappedConfig__secretAccessKey",
        "storage__files__wrappedConfig__staticFileURLPrefix",
        "storage__files__wrappedConfig__tenantPrefix",
        "storage__files__wraps",
        "storage__images__accessKeyId",
        "storage__images__adapter",
        "storage__images__bucket",
        "storage__images__cdnUrl",
        "storage__images__endpoint",
        "storage__images__forcePathStyle",
        "storage__images__metricsTenant",
        "storage__images__metricsTextfilePath",
        "storage__images__multipartChunkSizeBytes",
        "storage__images__multipartUploadThresholdBytes",
        "storage__images__quarantinePath",
        "storage__images__region",
        "storage__images__secretAccessKey",
        "storage__images__staticFileURLPrefix",
        "storage__images__tenantPrefix",
        "storage__images__verdictSocketPath",
        "storage__images__verdictSource",
        "storage__images__wrappedConfig__accessKeyId",
        "storage__images__wrappedConfig__bucket",
        "storage__images__wrappedConfig__cdnUrl",
        "storage__images__wrappedConfig__endpoint",
        "storage__images__wrappedConfig__forcePathStyle",
        "storage__images__wrappedConfig__multipartChunkSizeBytes",
        "storage__images__wrappedConfig__multipartUploadThresholdBytes",
        "storage__images__wrappedConfig__region",
        "storage__images__wrappedConfig__secretAccessKey",
        "storage__images__wrappedConfig__staticFileURLPrefix",
        "storage__images__wrappedConfig__tenantPrefix",
        "storage__images__wraps",
        "storage__media__accessKeyId",
        "storage__media__adapter",
        "storage__media__bucket",
        "storage__media__cdnUrl",
        "storage__media__endpoint",
        "storage__media__forcePathStyle",
        "storage__media__metricsTenant",
        "storage__media__metricsTextfilePath",
        "storage__media__multipartChunkSizeBytes",
        "storage__media__multipartUploadThresholdBytes",
        "storage__media__quarantinePath",
        "storage__media__region",
        "storage__media__secretAccessKey",
        "storage__media__staticFileURLPrefix",
        "storage__media__tenantPrefix",
        "storage__media__verdictSocketPath",
        "storage__media__verdictSource",
        "storage__media__wrappedConfig__accessKeyId",
        "storage__media__wrappedConfig__bucket",
        "storage__media__wrappedConfig__cdnUrl",
        "storage__media__wrappedConfig__endpoint",
        "storage__media__wrappedConfig__forcePathStyle",
        "storage__media__wrappedConfig__multipartChunkSizeBytes",
        "storage__media__wrappedConfig__multipartUploadThresholdBytes",
        "storage__media__wrappedConfig__region",
        "storage__media__wrappedConfig__secretAccessKey",
        "storage__media__wrappedConfig__staticFileURLPrefix",
        "storage__media__wrappedConfig__tenantPrefix",
        "storage__media__wraps",
        "theme__uploadLimits__compressedBytes",
        "theme__uploadLimits__entryUncompressedBytes",
        "theme__uploadLimits__totalUncompressedBytes",
        "url",
    }
)
# The only settings a restack may change after a tenant's first stack. Every other setting holds the
# value the installed file has: a request that omits it gets that value, an equal value passes, and
# a different or added value is refused by name. A name added to ENVIRONMENT_NAMES later is frozen
# until it is listed here. `mail` and `mail__transport` are frozen too, `mail__transport` with the
# one release described at MAIL_TRANSPORT.
# The settings whose absence means something to Ghost: no cap, and federation not locked off. Each
# is removed only by the explicit value `null`; leaving it out keeps what is installed.
REMOVABLE_NAMES: Final = frozenset(
    {
        "hostSettings__limits__limitSocialWeb__disabled",
        "hostSettings__limits__members__max",
        "hostSettings__limits__staff__max",
    }
)

RESTACKABLE_SETTINGS: Final = frozenset(
    {
        "adminToolbar__url",
        "announcementBar__url",
        "client_sentry__disabled",
        "comments__url",
        "hostSettings__limits__limitSocialWeb__disabled",
        "hostSettings__limits__members__max",
        "hostSettings__limits__staff__max",
        "hostSettings__settingsOverrides__codeinjection_foot",
        "hostSettings__settingsOverrides__codeinjection_head",
        "hostSettings__settingsOverrides__firstpromoter",
        "hostSettings__settingsOverrides__portal_signup_checkbox_required",
        "hostSettings__settingsOverrides__portal_signup_terms_html",
        "hostSettings__settingsOverrides__transistor",
        "portal__url",
        "signupForm__url",
        "sodoSearch__styles",
        "sodoSearch__url",
        "theme__uploadLimits__compressedBytes",
        "theme__uploadLimits__entryUncompressedBytes",
        "theme__uploadLimits__totalUncompressedBytes",
    }
)
# `mail__transport` is frozen, with one exception: it may move from exactly `stub` to exactly
# `SMTP`, and only when this slug's awaiting-import record says `passed`. Nothing else may change.
MAIL_TRANSPORT: Final = "mail__transport"
MAIL_TRANSPORT_STUB: Final = "stub"
MAIL_TRANSPORT_SMTP: Final = "SMTP"
# No tenant script on the shared domain: the two code-injection settings may only ever be empty.
CODE_INJECTION_NAMES: Final = (
    "hostSettings__settingsOverrides__codeinjection_foot",
    "hostSettings__settingsOverrides__codeinjection_head",
)
# The only values the controller sends the switches: error reporting off, and the two third-party
# integrations off. Any other value, or a secret reference, is refused by name.
SWITCH_VALUES: Final = {
    "client_sentry__disabled": "true",
    "hostSettings__settingsOverrides__firstpromoter": "false",
    "hostSettings__settingsOverrides__transistor": "false",
}
# A widget address is `<the site's own url>/bl-assets/<one of these>`: the seven files the edge
# image holds. Any other address is refused by name, and its value is never printed.
WIDGET_ADDRESS_NAMES: Final = (
    "adminToolbar__url",
    "announcementBar__url",
    "comments__url",
    "portal__url",
    "signupForm__url",
    "sodoSearch__styles",
    "sodoSearch__url",
)
WIDGET_FILE_NAMES: Final = frozenset(
    {
        "admin-toolbar.min.js",
        "announcement-bar.min.js",
        "comments-ui.min.js",
        "portal.min.js",
        "signup-form.min.js",
        "sodo-search.min.css",
        "sodo-search.min.js",
    }
)
# The most names one request may carry: every name the set holds, so a maximal render is
# never refused for its size. The allow-list above bounds the names; this is its count.
MAX_ENVIRONMENT: Final = len(ENVIRONMENT_NAMES)
# Printable ASCII but for `$`, which compose would read as a reference.
ENV_LITERAL_PATTERN: Final = re.compile(r"\A[ -#%-~]{0,500}\Z")
SECRET_NAME_PATTERN: Final = re.compile(r"\AGHOST_[A-Z0-9_]{1,56}\Z")
# The app host's own private address, written by the role: where a tenant's ports are published.
BIND_ADDRESS_FILE: Final = "bind-address"
BIND_ADDRESS_PATTERN: Final = re.compile(
    r"\A(10(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}"
    r"|172\.(1[6-9]|2[0-9]|3[01])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){2}"
    r"|192\.168(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){2})\n?\Z"
)
# The stack's fixed posture. Mirrors the platform renderer's runtime posture for a paying tenant.
GHOST_CONTAINER_PORT: Final = 2368
GHOST_STOP_GRACE_PERIOD: Final = "60s"
TMPFS_SIZE: Final = "128m"
MEMORY_LIMIT: Final = "640m"
CONTENT_MOUNT: Final = "/var/lib/ghost/content"
ADAPTERS_MOUNT: Final = "/var/lib/ghost/content/adapters"
METRICS_MOUNT: Final = "/var/lib/ghost/metrics"
# The judge insists on a pin line. This one is never written: it only lets the judge read the rest.
JUDGE_PLACEHOLDER_PIN: Final = "IMAGE=ghcr.io/branchleft/ghost-tenant@sha256:" + "0" * 64 + "\n"

# The promotion import. A key pair is made on this host for one slug and one
# promotion: the private half stays here, root-only, and only the public half leaves. The demo
# encrypts the bundle to it; `import` decrypts it in memory and pipes the plaintext into the site's
# own container, so no plaintext is ever written to a disk. The key is removed after a successful
# import, or when it expires, whichever comes first.
IMPORT_DIR_MODE: Final = 0o700
KEY_LIFETIME_SECONDS: Final = 7 * 24 * 60 * 60
IMPORT_HEADER_LIMIT: Final = 1024
# One role default for the largest bundle the host will receive. Set low until ghost-platform#1528
# reports the largest size its import has proved in the tenant's container; raise it only then.
MAX_BUNDLE_BYTES: Final = 64 * 1024 * 1024
# Receiving: the bundle is spooled to the import directory in chunks, still encrypted.
STREAM_CHUNK_BYTES: Final = 64 * 1024
SPOOL_PREFIX: Final = ".bundle-"
SIDECAR_LIMIT: Final = 4096
STACK_FILE_LIMIT: Final = 256 * 1024
IMPORT_HEADER_KEYS: Final = frozenset(
    {"promotion", "attempt", "colour", "demo_origin", "sha256", "length"}
)
SIDECAR_KEYS: Final = frozenset({"slug", "promotion", "attempt", "public", "expires"})
# The awaiting-import record (one per slug): "awaiting" until the import passes, then "passed". It
# is never removed. `report` holds the lines the import printed, so a repeated import returns them.
AWAITING_DIR_MODE: Final = 0o700
AWAITING_LIMIT: Final = 8192
AWAITING_KEYS: Final = frozenset({"slug", "promotion", "state", "report"})
# Set by later steps: whether the site was published, the import approval time, and its colour.
AWAITING_OPTIONAL_KEYS: Final = frozenset(
    {
        "published",
        "approved_at",
        "colour",
        "passed_at",
        "approval_id",
        "site_newest",
        "resetting",
        "reset_counts",
        "reset_newest",
    }
)
AWAITING_STATES: Final = frozenset({"awaiting", "passed", "publishing"})
PROMOTION_PATTERN: Final = re.compile(r"\A[a-z0-9][a-z0-9-]{0,62}\Z")
# An attempt is one try at one promotion's import under the same approval: a retry is a new one.
ATTEMPT_PATTERN: Final = re.compile(r"\A[a-z0-9][a-z0-9-]{0,62}\Z")
SHA256_HEX_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")
AGE_PUBLIC_PATTERN: Final = re.compile(r"\Aage1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}\Z")
AGE_PUBLIC_LINE: Final = re.compile(r"^Public key: (age1[a-z0-9]{58})$", re.MULTILINE)
# The media base is read from the rendered environment and checked here; it is never the request's.
# It is built as the platform builds a tenant's media address: the object-storage address, then the
# tenant's prefix when one is set. staticFileURLPrefix is a key prefix, not an address.
MEDIA_CDN_NAME: Final = "storage__media__wrappedConfig__cdnUrl"
MEDIA_CDN_FALLBACK_NAME: Final = "storage__media__cdnUrl"
MEDIA_PREFIX_NAME: Final = "storage__media__wrappedConfig__tenantPrefix"
MEDIA_PREFIX_FALLBACK_NAME: Final = "storage__media__tenantPrefix"
MEDIA_BASE_PATTERN: Final = re.compile(
    r"\Ahttps://[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?(/[A-Za-z0-9._~-]{1,100}){0,4}\Z"
)
IMPORT_RUNNER: Final = "/opt/branchleft/export-bundler/site-import.cjs"
IMPORT_MARKER: Final = "/var/lib/ghost/content/data/site-import.marker"
RUNNER_REFUSAL: Final = re.compile(r"site import refused at ([a-z-]+)")
# Run inside the site's container after the program is started. It finds the program by its path
# (the brackets match the path but not this script's own text), asks it to stop, and exits 0 only
# when no process with that path is left. It exits 1 if one still runs after its grace.
STOP_SCRIPT: Final = (
    "n=0\n"
    "while :; do\n"
    "  found=\n"
    "  for d in /proc/[0-9]*; do\n"
    "    if tr '\\0' ' ' < \"$d/cmdline\" 2>/dev/null"
    " | grep -q '[/]opt/branchleft/export-bundler/site-import[.]cjs'; then\n"
    '      found="$found ${d#/proc/}"\n'
    "    fi\n"
    "  done\n"
    '  [ -z "$found" ] && exit 0\n'
    "  n=$((n + 1))\n"
    "  sig=\n"
    '  if [ "$n" -eq 1 ]; then sig=TERM; fi\n'
    '  if [ "$n" -eq 11 ]; then sig=KILL; fi\n'
    '  if [ -n "$sig" ]; then for p in $found; do kill -s "$sig" "$p" 2>/dev/null; done; fi\n'
    '  [ "$n" -ge 21 ] && exit 1\n'
    "  sleep 1\n"
    "done\n"
)

CHILD_ENVIRONMENT: Final = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}

EXIT_DONE: Final = 0
EXIT_REFUSED: Final = 1
EXIT_USAGE: Final = 2
EXIT_BUSY: Final = 3
EXIT_FAILED: Final = 4


class RefusedError(Exception):
    """The request is not allowed. The reason is a fixed word and never echoes the request."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


class FailedError(Exception):
    """A step the request was allowed to run did not finish."""

    def __init__(self, step: str, detail: str = "") -> None:
        super().__init__(step)
        self.step = step
        self.detail = detail


class Terminated(BaseException):
    """A termination signal reached the program. It is a BaseException, so the claim's cleanup runs
    on it and no handler written for an ordinary error catches it by accident."""


# A dropped connection sends SIGHUP to the session, which sudo relays. Both clean up the same way.
TERMINATION_SIGNALS: Final = (signal.SIGTERM, signal.SIGHUP)


def on_termination(signum: int, frame: FrameType | None) -> NoReturn:
    raise Terminated(signum)


def refuse(reason: str, detail: str = "") -> NoReturn:
    """Stop the request with a refusal. A detail is allowed only where it can hold no value.

    Raises:
        RefusedError: always.
    """
    raise RefusedError(reason, detail)


def fail(step: str, detail: str = "") -> NoReturn:
    """Stop the request with a failed step.

    Raises:
        FailedError: always.
    """
    raise FailedError(step, detail)


@dataclass(frozen=True)
class Paths:
    """Every path the program touches. The defaults are the host's; tests give their own."""

    etc_dir: str = "/etc/branchleft"
    opt_dir: str = "/opt/branchleft"
    entry_dir: str = "/etc/branchleft/tenant-entry"
    volume_program: str = "/root/platform-provision/provision_tenant_volume.py"
    secrets_program: str = "/root/platform-provision/render_tenant_secrets.py"
    owner_program: str = "/root/platform-provision/provision-owner.mjs"
    slot_program: str = "/usr/local/sbin/branchleft-provision-deploy-slot"
    judge_module: str = "/usr/local/lib/branchleft-tenant-entry/tenant_compose_check.py"
    mail_key_module: str = "/usr/local/lib/branchleft-tenant-entry/branchleft_mail_key.py"
    systemctl: str = "/usr/bin/systemctl"
    docker: str = "/usr/bin/docker"
    # The tenant health router's env files and unit template. The claim's enable step writes the
    # env file and starts the router; a host whose release has not installed the template has none.
    router_env_dir: str = "/etc/branchleft/tenant-health"
    router_unit_file: str = "/etc/systemd/system/branchleft-tenant-health@.service"
    env: str = "/usr/bin/env"
    # The registry read key's directory, the one the compose unit reads as DOCKER_CONFIG.
    registry_config: str = "/etc/branchleft/registry/docker"
    node: str = "/usr/local/lib/branchleft-tenant-entry/node/bin/node"
    import_dir: str = "/var/lib/branchleft/tenant-entry/import"
    awaiting_dir: str = "/var/lib/branchleft/tenant-entry/awaiting"
    age: str = "/usr/bin/age"
    age_keygen: str = "/usr/bin/age-keygen"
    # The tenant host's own signing key: root-only, made by the role, never read
    # back. Its public half is published beside it, as the host's age identity is.
    ssh_keygen: str = "/usr/bin/ssh-keygen"
    signing_key: str = "/etc/branchleft/tenant-signing/key"
    signing_principal: str = "tenant-host"
    root_uid: int = 0
    # The offline proof: where the staged bundle goes, the pinned trust root, the pinned gh and the
    # deploy wrapper whose offline verifier checks it. Defaults are the host's own paths.
    staging_dir: str = "/var/lib/branchleft/attestations"
    trusted_root: str = "/etc/branchleft/attestation/trusted_root.jsonl"
    gh_bin: str = "/usr/local/libexec/branchleft-verifier/gh"
    deploy_wrapper: str = "/usr/local/sbin/branchleft-deploy"


@dataclass(frozen=True)
class Outcome:
    """What a step's program returned."""

    returncode: int
    stdout: str
    stderr: str
    # The same stdout as bytes, for a program whose output is binary (the decrypted bundle).
    stdout_bytes: bytes = b""


class Runner(Protocol):
    """Runs one fixed argument list. A step keeps STEP_TIMEOUT_SECONDS unless it names its own."""

    def __call__(
        self, argv: Sequence[str], stdin: bytes | None, timeout: float = STEP_TIMEOUT_SECONDS
    ) -> Outcome: ...


Logger = Callable[[str], None]


def run_command(
    argv: Sequence[str], stdin: bytes | None, timeout: float = STEP_TIMEOUT_SECONDS
) -> Outcome:
    """Run one fixed argument list with a clean environment, a timeout and no shell."""
    try:
        done = subprocess.run(  # noqa: S603  # argv holds fixed program paths and checked words.
            # As bytes, so that this process's own locale does not decide whether a word can be
            # passed.
            [word.encode("utf-8") for word in argv],
            input=stdin,
            stdin=None if stdin is not None else subprocess.DEVNULL,
            capture_output=True,
            env=CHILD_ENVIRONMENT,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        fail("timeout")
    except OSError:
        fail("program-missing")
    return Outcome(
        done.returncode,
        done.stdout.decode("utf-8", "replace"),
        done.stderr.decode("utf-8", "replace"),
        done.stdout,
    )


def free_bytes_of(path: str) -> int:
    """Bytes a non-root user may still write on the filesystem holding `path`."""
    info = os.statvfs(path)
    return info.f_bavail * info.f_frsize


@dataclass(frozen=True)
class ImportLimits:
    """The bounds on receiving one bundle. The defaults are the host's; tests give their own.

    `idle_seconds` is the longest a sender may go quiet; `total_seconds` the longest a whole bundle
    may take. `free_reserve` is what must stay free once the bundle is spooled.
    """

    idle_seconds: float = 30.0
    total_seconds: float = 600.0
    free_reserve: int = 256 * 1024 * 1024
    free_bytes: Callable[[str], int] = free_bytes_of


@dataclass(frozen=True)
class Spooled:
    """A received bundle: its encrypted copy in the import directory, and the checked header."""

    path: str
    header: Mapping[str, object]


@dataclass
class Host:
    """What a step works with: the paths, the runner, the request's own stdin and its limits."""

    paths: Paths
    runner: Runner
    stdin: IO[bytes]
    limits: ImportLimits = ImportLimits()
    bundle: Spooled | None = None


def parse_request(text: str | None) -> tuple[str, str]:
    """Return the verb and the slug, or refuse. The text is never repeated in a refusal."""
    if text is None or len(text) > 64:
        refuse("request-shape")
    match = REQUEST_PATTERN.match(text)
    if match is None:
        refuse("request-shape")
    verb, slug = match.group(1), match.group(2)
    if verb not in VERBS:
        refuse("unknown-verb")
    if SLUG_PATTERN.match(slug) is None:
        refuse("slug-shape")
    return verb, slug


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            refuse("payload-not-json")
        result[key] = value
    return result


def read_object(host: Host) -> dict[str, object]:
    """Read one JSON object from stdin, of at most MAX_PAYLOAD bytes, with no repeated key."""
    raw = host.stdin.read(MAX_PAYLOAD + 1)
    if len(raw) > MAX_PAYLOAD:
        refuse("payload-too-large")
    try:
        parsed: object = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (ValueError, RecursionError):
        refuse("payload-not-json")
    if not isinstance(parsed, dict):
        refuse("payload-not-object")
    payload: dict[str, object] = parsed
    return payload


def read_payload(
    host: Host, keys: frozenset[str], optional: frozenset[str] = frozenset()
) -> dict[str, object]:
    """Read one JSON object from stdin: every key of `keys`, and no other but `optional` ones."""
    payload = read_object(host)
    if set(payload) - optional != set(keys):
        refuse("payload-keys")
    return payload


def text_field(payload: Mapping[str, object], name: str, pattern: re.Pattern[str]) -> str:
    """Return a payload field that is a string and matches `pattern`, or refuse by its name."""
    value = payload[name]
    if not isinstance(value, str) or pattern.match(value) is None:
        refuse(f"field-{name}")
    return value


def check_register_dir(host: Host) -> None:
    """The register directory is a real directory, root's, mode 0700. Anything else stops."""
    try:
        info = os.lstat(host.paths.entry_dir)
    except OSError:
        refuse("register-unsafe")
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != host.paths.root_uid
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        refuse("register-unsafe")


def marker_path(host: Host, slug: str) -> str:
    return os.path.join(host.paths.entry_dir, f"{slug}.json")


def env_path(host: Host, slug: str) -> str:
    return os.path.join(host.paths.etc_dir, f"{slug}.env")


def slot_path(host: Host, slug: str) -> str:
    return os.path.join(host.paths.etc_dir, "deploy-slots", f"{slug}.pub")


def stack_dir(host: Host, slug: str) -> str:
    return os.path.join(host.paths.opt_dir, slug)


def compose_path(host: Host, slug: str) -> str:
    return os.path.join(stack_dir(host, slug), "compose.yml")


def image_env_path(host: Host, slug: str) -> str:
    return os.path.join(host.paths.etc_dir, f"{slug}.image.env")


def read_marker(host: Host, path: str) -> dict[str, int]:
    """Read one marker: a regular file, root's, mode 0600, holding the uid and the port."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        refuse("register-unsafe")
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != host.paths.root_uid
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            refuse("register-unsafe")
        try:
            parsed: object = json.loads(handle.read(4096).decode("utf-8"))
        except ValueError:
            refuse("register-unsafe")
    if not isinstance(parsed, dict):
        refuse("register-unsafe")
    uid, port = parsed.get("uid"), parsed.get("port")
    if not isinstance(uid, int) or not isinstance(port, int):
        refuse("register-unsafe")
    return {"uid": uid, "port": port}


def all_markers(host: Host) -> dict[str, dict[str, int]]:
    """Every marker, read one by one. An unreadable one stops the request."""
    markers: dict[str, dict[str, int]] = {}
    for name in sorted(os.listdir(host.paths.entry_dir)):
        if name.startswith(".") or not name.endswith(".json"):
            continue
        markers[name.removesuffix(".json")] = read_marker(
            host, os.path.join(host.paths.entry_dir, name)
        )
    return markers


def list_claims(host: Host) -> dict[str, int]:
    """Ask the volume program which slugs hold a uid. A line it cannot read stops the request."""
    outcome = host.runner([host.paths.volume_program, "--list-claims"], None)
    if outcome.returncode != 0:
        fail("claims")
    claims: dict[str, int] = {}
    for line in outcome.stdout.splitlines():
        match = CLAIM_LINE_PATTERN.match(line)
        if match is None:
            fail("claims-unreadable")
        claims[match.group(1)] = int(match.group(2))
    return claims


def file_is_closed(host: Host, path: str) -> bool:
    """True for a regular file, not a link, root's, mode 0600."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == host.paths.root_uid
        and stat.S_IMODE(info.st_mode) == 0o600
    )


def unit_name(slug: str) -> str:
    return f"branchleft-compose@{slug}.service"


def unit_enabled(host: Host, slug: str) -> bool:
    outcome = host.runner([host.paths.systemctl, "is-enabled", unit_name(slug)], None)
    return outcome.returncode == 0 and outcome.stdout.strip() == "enabled"


def require_claimed(host: Host, slug: str) -> dict[str, int]:
    """The slug was claimed through this entry point and still holds its uid."""
    check_register_dir(host)
    if not os.path.lexists(marker_path(host, slug)):
        refuse("not-claimed-here")
    marker = read_marker(host, marker_path(host, slug))
    if slug not in list_claims(host):
        refuse("claim-missing")
    return marker


def require_secrets(host: Host, slug: str) -> dict[str, int]:
    """The secrets file is in place. Nothing that names the service runs before this."""
    marker = require_claimed(host, slug)
    if not file_is_closed(host, env_path(host, slug)):
        refuse("secrets-first")
    return marker


def require_enabled(host: Host, slug: str) -> dict[str, int]:
    marker = require_secrets(host, slug)
    if not unit_enabled(host, slug):
        refuse("enable-first")
    return marker


def secret_forms(value: str) -> tuple[str, ...]:
    """The ways a value can show in a message: as it is, and escaped as JSON or as a Python repr."""
    return (value, json.dumps(value)[1:-1], repr(value)[1:-1])


def detail_of(outcome: Outcome, hidden: Iterable[str] = ()) -> str:
    """A step's own message, withheld whole if it holds a hidden value in any form, then cut short.

    The check runs on the whole message before the cut, so a value that the cut would split still
    counts, and a value escaped by a program's JSON or repr output still counts.
    """
    text = (outcome.stderr or outcome.stdout).strip()
    forms = [form for value in hidden if value for form in secret_forms(value)]
    if any(form in text for form in forms):
        return "withheld: the message held a secret value"
    return text[:1000]


def slug_in_use(host: Host, slug: str) -> bool:
    """True when any file or register of the slug already exists on the host."""
    candidates = (
        marker_path(host, slug),
        env_path(host, slug),
        os.path.join(host.paths.opt_dir, slug),
        image_env_path(host, slug),
        slot_path(host, slug),
    )
    return any(os.path.lexists(path) for path in candidates)


def first_free_uid(taken: set[int]) -> int:
    for uid in range(UID_MIN, MAIL_SLOT_MAX + 1):
        if uid not in taken and uid not in RESERVED_UIDS:
            return uid
    refuse("no-free-uid")


def first_free_port(taken: set[int]) -> int:
    for block in range(PORT_BLOCKS):
        base = PORT_BASE + block * PORT_BLOCK_SIZE
        if base not in taken:
            return base
    refuse("no-free-port")


def write_marker(host: Host, slug: str, uid: int, port: int) -> None:
    """Make the marker whole or not at all.

    The bytes go to a temporary file in the register first, are flushed and synced, and only then
    are linked to the marker's name. The link is exclusive, so a marker is never replaced, and a
    write that fails (a full disk, say) leaves no half marker behind: the temporary file is removed
    and the slug is free for a retry. The temporary name starts with a dot, which the marker scan
    skips.
    """
    fd, temporary = tempfile.mkstemp(prefix=".marker-", suffix=".tmp", dir=host.paths.entry_dir)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(json.dumps({"uid": uid, "port": port}).encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, marker_path(host, slug), follow_symlinks=False)
        except FileExistsError:
            refuse("slug-in-use")
    finally:
        os.unlink(temporary)


def step_claim(host: Host, slug: str) -> list[str]:
    """Take a uid and four ports for a slug that exists nowhere, then make its volumes."""
    check_register_dir(host)
    release_orphan_marker(host, slug)
    if slug_in_use(host, slug):
        refuse("slug-in-use")
    claims = list_claims(host)
    if slug in claims:
        refuse("slug-in-use")
    markers = all_markers(host)
    uid = first_free_uid(set(claims.values()) | {m["uid"] for m in markers.values()})
    port = first_free_port({m["port"] for m in markers.values()})
    try:
        write_marker(host, slug, uid, port)
    except OSError:
        fail("marker")
    # Every way out of the volume step, a timeout, a missing program or a termination signal
    # included, releases the marker when no claim sits behind it, so a retry needs no hand step.
    try:
        outcome = host.runner([host.paths.volume_program, "--uid", str(uid), slug], None)
    except BaseException:
        release_unclaimed_marker(host, slug)
        raise
    if outcome.returncode != 0:
        release_unclaimed_marker(host, slug)
        fail("volumes", detail_of(outcome))
    return [
        f"claimed uid={uid} port_a={port} port_b={port + 1} port_health={port + 2} "
        f"port_front={port + 3}"
    ]


def release_orphan_marker(host: Host, slug: str) -> None:
    """Remove a marker a failed claim left behind, so the slug can be claimed again.

    Only this program writes markers, so a valid marker with no claim behind it is a failed claim's.
    An unreadable marker, or one whose claim stands, keeps the slug in use. When the listing fails,
    nothing is removed, and the request stops with the listing's own failure.
    """
    path = marker_path(host, slug)
    if not os.path.lexists(path):
        return
    try:
        read_marker(host, path)
    except RefusedError:
        refuse("slug-in-use")
    if slug in list_claims(host):
        refuse("slug-in-use")
    os.unlink(path)


def release_unclaimed_marker(host: Host, slug: str) -> None:
    """Remove the slug's marker unless the volume program lists a claim for it.

    A marker with no claim holds the slug for nothing, and a listed claim keeps its marker. When the
    listing itself fails, neither can be shown, so the marker stays: the failure that stopped the
    claim is what the caller reports, and the next claim settles the marker with a working listing
    (release_orphan_marker). Removing it here would drop the marker of a claim that may stand.
    """
    try:
        claimed = slug in list_claims(host)
    except FailedError:
        return
    if not claimed:
        os.unlink(marker_path(host, slug))


def step_secrets(host: Host, slug: str) -> list[str]:
    """Fill the tenant's secrets file from the template and values on stdin, through the program."""
    require_claimed(host, slug)
    payload = read_payload(host, frozenset({"template", "values"}))
    template = payload["template"]
    values = payload["values"]
    if not isinstance(template, str) or len(template) > MAX_TEMPLATE or "\x00" in template:
        refuse("field-template")
    if not isinstance(values, dict) or not 0 < len(values) <= 32:
        refuse("field-values")
    given: dict[str, str] = {}
    for name, value in values.items():
        if (
            not isinstance(name, str)
            or KEY_NAME_PATTERN.match(name) is None
            or not isinstance(value, str)
            or not 0 < len(value) <= 4096
        ):
            refuse("field-values")
        given[name] = value
    fd, template_file = tempfile.mkstemp(prefix=".template-", dir=host.paths.entry_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(template)
        argv = [
            host.paths.secrets_program,
            f"--slug={slug}",
            f"--template-file={template_file}",
            f"--etc-dir={host.paths.etc_dir}",
        ]
        outcome = host.runner(argv, json.dumps(given).encode("utf-8"))
    finally:
        os.unlink(template_file)
    hidden = list(given.values())
    if outcome.returncode != 0:
        fail("secrets", detail_of(outcome, hidden))
    if not file_is_closed(host, env_path(host, slug)):
        fail("secrets-file")
    return [detail_of(Outcome(0, outcome.stdout, ""), hidden) or "written"]


def router_unit_name(uid: int) -> str:
    return f"branchleft-tenant-health@{uid}.service"


def router_env_text(port: int, bind_address: str) -> str:
    """The router's env file. The role writes these same bytes at release, so neither rewrites."""
    return (
        "# Written by the tenant entry point and by Ansible: the same bytes. "
        "The tenant's app port, "
        "its health port (app port + 2) and this host's address.\n"
        f"APP_PORT={port}\nHEALTH_PORT={port + 2}\nBIND_ADDRESS={bind_address}\n"
    )


def start_router(host: Host, marker: dict[str, int]) -> str:
    """Write the claim's router env file and start its router unit. Never starts the tenant's unit.

    Answers `absent` when the release has not installed the router's unit template or env directory,
    so a host with the router off writes nothing. Otherwise the env file is replaced in one rename,
    the unit is enabled and started, and it must read `active`. Stopping the router of a tenant that
    has left stays with the role, at the next release.
    """
    paths = host.paths
    if not os.path.lexists(paths.router_unit_file) or not os.path.isdir(paths.router_env_dir):
        return "absent"
    bind_address = read_bind_address(host)
    uid = marker["uid"]
    final = os.path.join(paths.router_env_dir, f"{uid}.env")
    temp = stage_file(final, router_env_text(marker["port"], bind_address), 0o644, paths.root_uid)
    try:
        os.replace(temp, final)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)
        raise
    unit = router_unit_name(uid)
    enabled = host.runner([paths.systemctl, "enable", unit], None)
    if enabled.returncode != 0:
        fail("router", detail_of(enabled))
    started = host.runner([paths.systemctl, "start", unit], None)
    if started.returncode != 0:
        fail("router", detail_of(started))
    state = host.runner([paths.systemctl, "is-active", unit], None).stdout.strip()
    if state != "active":
        fail("router", state or "unknown")
    return "started"


def step_enable(host: Host, slug: str) -> list[str]:
    """Enable the tenant's unit, never start it: it has no image pin until its first deploy.

    The claim's health router is started here too, so it runs from the claim, not the next release.
    The router goes first: if its start fails, the tenant's unit stays not enabled, so the
    controller's retry (which calls enable only while status reads enabled=no) runs it again.
    """
    marker = require_secrets(host, slug)
    router = start_router(host, marker)
    outcome = host.runner([host.paths.systemctl, "enable", unit_name(slug)], None)
    if outcome.returncode != 0 or not unit_enabled(host, slug):
        fail("enable", detail_of(outcome))
    return ["enabled", f"router={router}"]


class VerdictLike(Protocol):
    """What the judge returns: the rules broken, whether the claim agrees, the normalised pin."""

    @property
    def refusals(self) -> tuple[str, ...]: ...

    @property
    def claim_state(self) -> str: ...

    @property
    def image_env(self) -> str: ...


@dataclass(frozen=True)
class Judge:
    """The tenant compose judge, loaded from the one file the role installs for it."""

    params_from_mapping: Callable[[Mapping[str, object]], object]
    judge: Callable[[object], VerdictLike]


class MailKeyLike(Protocol):
    """The shared mail key module's entry points this program uses."""

    def domain_of(self, environment: Mapping[str, str]) -> str | None: ...

    def key_of(self, secrets_text: str) -> str | None: ...

    def Layout(self, entry_dir: str, etc_dir: str, opt_dir: str) -> object: ...  # noqa: N802

    def taken_by_another(self, layout: object, slug: str, domain: str) -> bool: ...

    def register_key(
        self,
        run: Callable[[Sequence[str], bytes | None], object],
        domain: str,
        key: str,
        docker: str,
    ) -> "MailKeySettled": ...


class MailKeySettled(Protocol):
    reason: str
    detail: str


def load_mail_key(host: Host) -> MailKeyLike:
    """Load the shared mail key module from its installed file, root's and closed like the judge."""
    path = host.paths.mail_key_module
    try:
        info = os.lstat(path)
    except OSError:
        fail("mail-key", "module-missing")
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != host.paths.root_uid
        or stat.S_IMODE(info.st_mode) & 0o022
    ):
        fail("mail-key", "module-unsafe")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("branchleft_mail_key", path)
    if spec is None or spec.loader is None:
        fail("mail-key", "module-missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return cast("MailKeyLike", module)


def require_mail_network(host: Host, uid: int) -> None:
    """Refuse a mail site whose network is not on the host, by name, before anything is written.

    The network `branchleft-mail-<uid>` is made by the mail spool's own stack, which declares all
    64 slot networks and runs before any site is claimed. This step does not make it: a network of
    the same name made outside that stack would collide with the spool's own definition when the
    spool next starts. So a missing network is `mail-network-missing`; the spool fixes it.
    """
    network = f"branchleft-mail-{uid}"
    inspect = [host.paths.docker, "network", "inspect", "--format={{.Name}}", network]
    done = host.runner(inspect, None)
    if done.returncode != 0 or done.stdout.strip() != network:
        refuse("mail-network-missing")


def register_stack_key(
    host: Host, slug: str, environment: Mapping[str, str], secrets_text: str
) -> None:
    """Register the site's key with the mail spool. A refusal and a failure are different words.

    Nothing is called when the address, the login or the sender is not the one site's name, or when
    the secrets file's key line is missing, doubled or not in the key's shape, or when another
    site's stack has the address: those are refusals. The spool's own answer decides the rest: a
    refusal by the store is `mail-key-refused`, and a spool that is down or cannot be told apart
    from an old image is a failure to try again.
    """
    mail_key = load_mail_key(host)
    domain = mail_key.domain_of(environment)
    key = mail_key.key_of(secrets_text)
    if domain is None or key is None:
        refuse("mail-key-refused")
    layout = mail_key.Layout(host.paths.entry_dir, host.paths.etc_dir, host.paths.opt_dir)
    if mail_key.taken_by_another(layout, slug, domain):
        refuse("mail-key-refused", "address-taken")
    settled = mail_key.register_key(host.runner, domain, key, host.paths.docker)
    if settled.reason.startswith("refused-"):
        refuse("mail-key-refused")
    if settled.reason.startswith("failed-"):
        fail(
            "mail-key",
            settled.reason.removeprefix("failed-")
            + ("" if not settled.detail else ": " + settled.detail),
        )


def load_judge(host: Host) -> Judge:
    """Load the judge from its installed file, which must be root's and closed to everyone else.

    The judge is the file tenant_compose runs on a stack before it delivers one, copied byte for
    byte by the role and held equal to it by a test. A file that is missing, a link, not root's or
    writable by another user stops the request.
    """
    path = host.paths.judge_module
    try:
        info = os.lstat(path)
    except OSError:
        fail("judge-missing")
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != host.paths.root_uid
        or stat.S_IMODE(info.st_mode) & 0o022
    ):
        refuse("judge-unsafe")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("tenant_compose_check", path)
    if spec is None or spec.loader is None:
        fail("judge-missing")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
        return Judge(
            cast(
                "Callable[[Mapping[str, object]], object]",
                module.params_from_mapping,
            ),
            cast("Callable[[object], VerdictLike]", module.judge),
        )
    except Exception:  # noqa: BLE001  # whatever is wrong with the file, the answer is one word.
        fail("judge-missing")


def read_secrets_text(host: Host, slug: str) -> str:
    """Read the tenant's closed secrets file for the judge, which checks it against the stack."""
    try:
        fd = os.open(env_path(host, slug), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        fail("secrets-file")
    with os.fdopen(fd, "rb") as handle:
        raw = handle.read(MAX_SECRETS_FILE + 1)
    if len(raw) > MAX_SECRETS_FILE:
        fail("secrets-file")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        fail("secrets-file")


def secret_values(secrets_text: str) -> list[str]:
    """The value of every KEY=value line, so that a message that repeats one can be withheld."""
    values = [line.partition("=")[2] for line in secrets_text.split("\n") if "=" in line]
    return [value for value in values if value]


def check_slot_targets(host: Host, slug: str) -> str:
    """Return the one file `stack` may write, after checking it is inside the slug's own slot.

    The slot is the slug's stack directory under the stack root. A stack root that is not a
    directory, not root's or open to a write by group or other, a stack directory that is a link,
    not a directory or not root's, and a path that resolves anywhere else are refused, so no
    request can place a file outside it.
    """
    root = host.paths.root_uid
    try:
        base_info = os.stat(host.paths.opt_dir)
    except OSError:
        refuse("path-outside-slot")
    if (
        not stat.S_ISDIR(base_info.st_mode)
        or base_info.st_uid != root
        or stat.S_IMODE(base_info.st_mode) & 0o022
    ):
        refuse("path-outside-slot")
    directory = stack_dir(host, slug)
    try:
        info = os.lstat(directory)
    except FileNotFoundError:
        pass
    except OSError:
        refuse("path-outside-slot")
    else:
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != root:
            refuse("path-outside-slot")
    compose = compose_path(host, slug)
    inside = os.path.realpath(os.path.dirname(compose)) == os.path.join(
        os.path.realpath(host.paths.opt_dir), slug
    )
    if not inside:
        refuse("path-outside-slot")
    return compose


@dataclass(frozen=True)
class StackParameters:
    """The checked parameters of one `stack` request. Nothing else reaches the stack."""

    size: str
    mail: bool
    environment: dict[str, str]
    removed: frozenset[str] = frozenset()


@dataclass(frozen=True)
class SizeCaps:
    """The resource caps of one size, as the platform's renderer states them."""

    cpus: str
    cpu_shares: int
    pids_limit: int
    nofile: int


# The three caps a stack may have. The host holds the numbers; a request only names one.
SIZES: Final = {
    "small": SizeCaps("0.5", 256, 128, 2048),
    "standard": SizeCaps("1.0", 512, 256, 4096),
    "large": SizeCaps("2.0", 1024, 512, 8192),
}


def read_stack_parameters(host: Host) -> StackParameters:
    """Read the request's parameters and check each against its schema, or refuse by name.

    A request that carries a pin or a compose text is refused for that: the first pin is
    branchleft-deploy's, which verifies the attestation, and the stack is built here. Any other
    key is `payload-keys`. A refusal names the field and never repeats a value.
    """
    payload = read_object(host)
    if PIN_KEYS & set(payload):
        refuse("pin-not-accepted")
    if COMPOSE_KEYS & set(payload):
        refuse("compose-not-accepted")
    if set(payload) != STACK_KEYS:
        refuse("payload-keys")
    size, mail, environment = payload["size"], payload["mail"], payload["environment"]
    if not isinstance(size, str) or size not in SIZES:
        refuse("field-size")
    if not isinstance(mail, bool):
        refuse("field-mail")
    if not isinstance(environment, dict) or not 0 < len(environment) <= MAX_ENVIRONMENT:
        refuse("field-environment")
    checked: dict[str, str] = {}
    removed: set[str] = set()
    for name, value in environment.items():
        if not isinstance(name, str) or ENV_KEY_PATTERN.match(name) is None:
            refuse("field-environment")
        if name not in ENVIRONMENT_NAMES:
            refuse("field-environment")
        if value is None:
            if name not in REMOVABLE_NAMES:
                refuse("field-environment", f"settings: {name}")
            removed.add(name)
            continue
        checked[name] = environment_value(value)
    judge_settings(checked)
    return StackParameters(size, mail, checked, frozenset(removed))


def judge_settings(values: Mapping[str, str]) -> None:
    """Refuse by name any value the switches and the code-injection boxes may not hold. The same
    rules judge a new request and the merged values a restack builds, so a value a site already
    runs is judged too."""
    for name in CODE_INJECTION_NAMES:
        if name in values and values[name] != "":
            refuse("field-environment", f"settings: {name}")
    for name, expected in SWITCH_VALUES.items():
        if name in values and values[name] != expected:
            refuse("field-environment", f"settings: {name}")


def check_widget_addresses(requested: Mapping[str, str], site_url: object) -> None:
    """Refuse a widget address the request sends unless it is exactly the site's own
    `<url>/bl-assets/<pinned file>`. Every address in `requested` is checked: a restack passes the
    merged values, so an address the site already runs is judged too. A refusal names the setting,
    never its value.
    """
    addresses = [name for name in WIDGET_ADDRESS_NAMES if name in requested]
    if not addresses:
        return
    if not isinstance(site_url, str):
        refuse("field-environment", "settings: url")
    allowed = {f"{site_url}/bl-assets/{file}" for file in WIDGET_FILE_NAMES}
    for name in addresses:
        if requested[name] not in allowed:
            refuse("field-environment", f"settings: {name}")


def environment_value(value: object) -> str:
    """One environment value as compose text: a literal with no `$`, or a reference to a secret."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if not 0 <= value <= 2**31:
            refuse("field-environment")
        return str(value)
    if isinstance(value, str):
        if ENV_LITERAL_PATTERN.match(value) is None:
            refuse("field-environment")
        return value
    if isinstance(value, dict) and set(value) == {"secret"}:
        name = value["secret"]
        if not isinstance(name, str) or SECRET_NAME_PATTERN.match(name) is None:
            refuse("field-environment")
        return f"${{{name}:?set {name} in the env file}}"
    refuse("field-environment")


def read_bind_address(host: Host) -> str:
    """The app host's private address, from the file the role writes (root's, closed, one line)."""
    path = os.path.join(host.paths.entry_dir, BIND_ADDRESS_FILE)
    if not file_is_closed(host, path):
        fail("bind-address")
    try:
        with open(path, encoding="ascii") as handle:
            text = handle.read(64)
    except (OSError, UnicodeDecodeError):
        fail("bind-address")
    if BIND_ADDRESS_PATTERN.match(text) is None:
        fail("bind-address")
    return text.strip()


def ghost_service(
    slug: str, uid: int, port: int, bind: str, caps: SizeCaps, parameters: StackParameters
) -> dict[str, object]:
    """One colour's Ghost service, fixed but for its port, its caps and its environment."""
    mail_network = f"branchleft-mail-{uid}"
    service: dict[str, object] = {
        "image": "${IMAGE}",
        "restart": "unless-stopped",
        "stop_grace_period": GHOST_STOP_GRACE_PERIOD,
        "user": f"{uid}:{uid}",
        "init": True,
        "read_only": True,
        "tmpfs": [f"/tmp:rw,noexec,nosuid,nodev,size={TMPFS_SIZE}"],  # noqa: S108  # in the container.
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "pids_limit": caps.pids_limit,
        "mem_limit": MEMORY_LIMIT,
        "memswap_limit": MEMORY_LIMIT,
        "cpus": caps.cpus,
        "cpu_shares": caps.cpu_shares,
        "ulimits": {"nofile": {"soft": caps.nofile, "hard": caps.nofile}},
        "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}},
        "ports": [f"{bind}:{port}:{GHOST_CONTAINER_PORT}"],
        "environment": dict(sorted(parameters.environment.items())),
    }
    if parameters.mail:
        service["networks"] = ["default", mail_network]
    service["volumes"] = [
        f"ghost-{slug}-content:{CONTENT_MOUNT}",
        f"ghost-{slug}-adapters:{ADAPTERS_MOUNT}:ro",
        f"ghost-{slug}-metrics:{METRICS_MOUNT}",
    ]
    service["healthcheck"] = {
        "test": [
            "CMD",
            "wget",
            "-q",
            "-O",
            "/dev/null",
            "--header",
            "X-Forwarded-Proto: https",
            f"http://127.0.0.1:{GHOST_CONTAINER_PORT}/",
        ],
        "interval": "30s",
        "timeout": "5s",
        "retries": 3,
        "start_period": "60s",
    }
    return service


def build_stack(
    slug: str, marker: Mapping[str, int], bind: str, parameters: StackParameters
) -> str:
    """The tenant's compose text, from the host's own template, its claim and the parameters.

    The text is JSON, which is YAML, so every value is quoted by the encoder and none can add a
    key. The uid and the port are the claim's. The file carries one Ghost service, colour a on the
    claimed port, and never two: the owner's Mode A ruling of 19 November is that a tenant runs one
    colour at a time, because two Ghosts on one database both resume an interrupted send and both
    poll for welcome mail, and the unit's `docker compose up -d` would start both. The claim's
    second port stays reserved for the colour switch, which writes the other colour in place of
    this one and never beside it.
    """
    uid, port = marker["uid"], marker["port"]
    caps = SIZES[parameters.size]
    document: dict[str, object] = {
        "name": slug,
        "services": {"ghost-a": ghost_service(slug, uid, port, bind, caps, parameters)},
    }
    if parameters.mail:
        network = f"branchleft-mail-{uid}"
        document["networks"] = {network: {"name": network, "external": True}}
    document["volumes"] = {
        f"ghost-{slug}-content": {"external": True},
        f"ghost-{slug}-adapters": {"external": True},
        f"ghost-{slug}-metrics": {"external": True},
    }
    return json.dumps(document, indent=2) + "\n"


def compose_matches(host: Host, path: str, text: str) -> bool:
    """True when the file at `path` is a plain root-owned file holding exactly `text`."""
    try:
        info = os.lstat(path)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != host.paths.root_uid
            or stat.S_IMODE(info.st_mode) & 0o022
        ):
            return False
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return False
    with os.fdopen(fd, "rb") as handle:
        return handle.read(len(text.encode("utf-8")) + 1) == text.encode("utf-8")


def stage_file(final: str, data: str, mode: int, root_uid: int) -> str:
    """Write `data` to a new temporary file beside `final`, closed to everyone but root."""
    temp = os.path.join(os.path.dirname(final), f".stack-{os.urandom(8).hex()}")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchown(handle.fileno(), root_uid, -1)
            handle.write(data.encode("utf-8"))
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
    except BaseException:
        os.unlink(temp)
        raise
    return temp


def place_file(temp: str, final: str) -> None:
    """Put the staged file in its place with no way to replace one that is there.

    A hard link fails when the name exists, whoever made it and whatever it is, so a file that
    appeared since the check is refused and not overwritten. The temporary name always goes.
    """
    try:
        os.link(temp, final)
    except FileExistsError:
        refuse("stack-exists")
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)


def step_stack(host: Host, slug: str) -> list[str]:
    """Write the tenant's compose file, built here from its claim and a few checked parameters.

    Only for a slug this entry point claimed whose secrets file is in place. The request carries
    parameters and never a compose text or an image pin: the stack comes from the host's own
    template, so its shape is not the caller's, and the first pin is written only by
    branchleft-deploy after it has verified the image's attestation. The tenant compose judge,
    the one tenant_compose runs, then reads the built text against the tenant's uid, the volume
    program's claims and the secrets file. A request repeated with the same parameters finds its
    file in place and succeeds; different parameters over an existing file are `stack-exists`.
    Nothing is replaced and nothing is written outside the slug's own slot.
    """
    marker = require_secrets(host, slug)
    parameters = read_stack_parameters(host)
    check_widget_addresses(parameters.environment, parameters.environment.get("url"))
    if parameters.mail:
        require_mail_network(host, marker["uid"])
    compose = check_slot_targets(host, slug)
    secrets_text = read_secrets_text(host, slug)
    text = build_stack(slug, marker, read_bind_address(host), parameters)
    if os.path.lexists(compose):
        if compose_matches(host, compose, text):
            # compose_matches has just proved the file equal to the text built from this request,
            # so the installed environment is the one the key is registered for.
            if parameters.mail:
                installed_environment, _ = installed_stack(host, slug)
                register_stack_key(host, slug, installed_environment, secrets_text)
            return ["compose.yml already in place"]
        refuse("stack-exists")
    judge_stack(host, slug, marker, text, secrets_text)
    if parameters.mail:
        register_stack_key(host, slug, parameters.environment, secrets_text)
    directory = os.path.dirname(compose)
    try:
        if not os.path.lexists(directory):
            os.mkdir(directory, STACK_DIR_MODE)
            os.chmod(directory, STACK_DIR_MODE)
        staged = stage_file(compose, text, COMPOSE_MODE, host.paths.root_uid)
    except FileExistsError:
        refuse("stack-exists")
    except OSError:
        fail("write")
    place_file(staged, compose)
    return ["compose.yml written"]


def judge_stack(
    host: Host, slug: str, marker: Mapping[str, int], text: str, secrets_text: str
) -> None:
    """Run the judge tenant_compose runs on the built text, against the claims and the secrets file.

    Refuses by the judge's own rules; a message that repeats a secret is withheld whole.
    """
    claims = list_claims(host)
    judge = load_judge(host)
    try:
        verdict = judge.judge(
            judge.params_from_mapping(
                {
                    "slug": slug,
                    "profile": "tenant",
                    "uid": marker["uid"],
                    "compose_text": text,
                    "secrets_env_text": secrets_text,
                    "image_env_text": JUDGE_PLACEHOLDER_PIN,
                    "claims_text": "".join(f"{name}={uid}\n" for name, uid in claims.items()),
                }
            )
        )
    except Exception as error:  # noqa: BLE001  # a traceback could carry the secrets: one word.
        fail("judge-yaml-missing" if type(error).__name__ == "YamlMissingError" else "judge")
    if verdict.refusals:
        # The judge's sentences name rules, services and key names and never a value; a message
        # that repeats a secret anyway is withheld whole.
        sentences = "; ".join(verdict.refusals)[:DETAIL_LIMIT]
        if any(value in sentences for value in secret_values(secrets_text)):
            sentences = "withheld: the message held a secret value"
        refuse("judge-refused", sentences)
    if verdict.claim_state != "same":
        refuse("claim-mismatch")


def installed_stack(host: Host, slug: str) -> tuple[dict[str, str], bool]:
    """The environment and the mail flag of the tenant's one Ghost service, as the file on the host.

    Refuses `stack-read` when the file is not the one this entry point wrote.
    """
    try:
        fd = os.open(compose_path(host, slug), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            parsed: object = json.loads(handle.read(MAX_PAYLOAD).decode("utf-8"))
    except (OSError, ValueError):
        fail("stack-read")
    services = parsed.get("services") if isinstance(parsed, dict) else None
    ghost = services.get("ghost-a") if isinstance(services, dict) else None
    environment = ghost.get("environment") if isinstance(ghost, dict) else None
    if not isinstance(ghost, dict) or not isinstance(environment, dict):
        fail("stack-read")
    if not all(
        isinstance(name, str) and isinstance(value, str) for name, value in environment.items()
    ):
        fail("stack-read")
    return cast(dict[str, str], environment), "networks" in ghost


def mail_release_passed(
    host: Host, slug: str, installed: Mapping[str, str], requested: Mapping[str, str]
) -> bool:
    """True when the request moves `mail__transport` from stub to SMTP and the slug's import passed.

    The awaiting record is read only for that exact change. A missing record, or one that says
    `awaiting`, is not a release; a record that cannot be trusted is refused by `read_awaiting`.
    """
    if installed.get(MAIL_TRANSPORT) != MAIL_TRANSPORT_STUB:
        return False
    if requested.get(MAIL_TRANSPORT) != MAIL_TRANSPORT_SMTP:
        return False
    record = read_awaiting(host, slug)
    return record is not None and record["state"] == "passed" and record.get("resetting") is None


def restack_parameters(host: Host, slug: str, requested: StackParameters) -> StackParameters:
    """The parameters a restack builds from: the request's values for the restackable settings,
    and the installed value for every other setting.

    A frozen setting that the request changes, adds, or sets to something other than its installed
    value is refused as `frozen-setting`, naming the settings and never a value. Omitting a frozen
    setting keeps its installed value. `mail` is frozen too. `mail__transport` may change only as
    `mail_release_passed` allows, and then the merged environment carries SMTP.
    """
    installed, installed_mail = installed_stack(host, slug)
    released = mail_release_passed(host, slug, installed, requested.environment)
    differing = [
        name
        for name in set(installed) | set(requested.environment)
        if name not in RESTACKABLE_SETTINGS
        and not (released and name == MAIL_TRANSPORT)
        and requested.environment.get(name, installed.get(name)) != installed.get(name)
    ]
    if requested.mail != installed_mail:
        differing.append("mail")
    if differing:
        refuse("frozen-setting", "settings: " + ", ".join(sorted(differing)))
    # A restackable name the request omits keeps its installed value; a cap or the federation lock
    # goes only on an explicit null. The merged values are judged by the same rules as a new
    # request, so an installed value those rules refuse is refused, not carried over.
    merged = dict(installed)
    for name in requested.removed:
        merged.pop(name, None)
    merged.update(
        (name, value)
        for name, value in requested.environment.items()
        if name in RESTACKABLE_SETTINGS
    )
    judge_settings(merged)
    check_widget_addresses(merged, installed.get("url"))
    if released:
        merged[MAIL_TRANSPORT] = MAIL_TRANSPORT_SMTP
    return StackParameters(requested.size, installed_mail, merged)


def step_restack(host: Host, slug: str) -> list[str]:
    """Replace an enabled tenant's compose file in place, under the same checks, then restart it.

    The request carries the same parameters as `stack` and never a uid, a port, a compose text or a
    pin. The new text is built from the claim, judged, and only then put over the old file in one
    rename, so a judge refusal leaves the file on disk unchanged. The running colour is restarted
    so it reads the new environment; a unit that is not running is not started by this verb.
    A retry after a failed restart finds the file in place and restarts again.
    """
    marker = require_enabled(host, slug)
    parameters = read_stack_parameters(host)
    compose = check_slot_targets(host, slug)
    if not stack_is_in_place(host, slug):
        refuse("stack-first")
    parameters = restack_parameters(host, slug, parameters)
    secrets_text = read_secrets_text(host, slug)
    text = build_stack(slug, marker, read_bind_address(host), parameters)
    if compose_matches(host, compose, text):
        lines = ["compose.yml already in place"]
    else:
        judge_stack(host, slug, marker, text, secrets_text)
        try:
            staged = stage_file(compose, text, COMPOSE_MODE, host.paths.root_uid)
        except OSError:
            fail("write")
        try:
            os.replace(staged, compose)
        except OSError:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(staged)
            fail("write")
        lines = ["compose.yml replaced"]
    lines.append(restart_colour(host, slug))
    return lines


def restart_colour(host: Host, slug: str) -> str:
    """Queue a restart of the tenant's unit if it is running, so the new file is read.

    `try-restart` restarts only a unit that is running, so nothing is started here. `--no-block`
    queues the job and returns at once: a unit's start can outlast the step timeout, and the
    reply says `deferred` rather than waiting on it or failing while systemd is still starting it.
    The state read after the queue says which case it was.
    """
    queued = host.runner([host.paths.systemctl, "try-restart", "--no-block", unit_name(slug)], None)
    if queued.returncode != 0:
        fail("restart", detail_of(queued))
    state = host.runner([host.paths.systemctl, "is-active", unit_name(slug)], None).stdout.strip()
    if state == "failed":
        fail("restart", "the unit is in a failed state")
    if state in ("active", "activating", "deactivating", "reloading"):
        return "deferred: restart queued, the new file is read when the unit starts"
    return "not restarted: not running, the file is read at its next start"


def step_key(host: Host, slug: str) -> list[str]:
    """Grant the slug's deploy slot to the public key on stdin, once."""
    require_enabled(host, slug)
    payload = read_payload(host, frozenset({"public_key"}))
    key = text_field(payload, "public_key", PUBLIC_KEY_PATTERN)
    if os.path.lexists(slot_path(host, slug)):
        refuse("slot-exists")
    argv = [host.paths.slot_program, "--public-key-file", "/dev/stdin"]
    # The stack directory is made by the compose delivery. It is this slug's own, because the
    # slug passed every check above, so the program's guard against a stranger's stack is met.
    if os.path.lexists(os.path.join(host.paths.opt_dir, slug)):
        argv.append("--adopt-existing-stack")
    outcome = host.runner([*argv, slug], (key + "\n").encode("utf-8"))
    if outcome.returncode != 0:
        fail("slot", detail_of(outcome, [key]))
    if not os.path.lexists(slot_path(host, slug)):
        fail("slot-register")
    return ["slot granted"]


def running_colour(host: Host, slug: str, colour: str) -> str:
    """The one running container of a slug's colour, or refuse."""
    found = host.runner(
        [
            host.paths.docker,
            "ps",
            "--quiet",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={slug}",
            "--filter",
            f"label=com.docker.compose.service=ghost-{colour}",
            "--filter",
            "status=running",
        ],
        None,
    )
    containers = found.stdout.split()
    if (
        found.returncode != 0
        or len(containers) != 1
        or not CONTAINER_ID_PATTERN.match(containers[0])
    ):
        refuse("container-not-running")
    return containers[0]


def step_owner(host: Host, slug: str) -> list[str]:
    """Make the Ghost owner before the site is reachable, through the platform's own script."""
    require_enabled(host, slug)
    payload = read_payload(
        host,
        frozenset({"colour", "name", "site_url", "site_title"}),
        optional=frozenset({"tagline"}),
    )
    colour = payload["colour"]
    if colour not in ("a", "b"):
        refuse("field-colour")
    name = text_field(payload, "name", OWNER_TEXT_PATTERN)
    title = text_field(payload, "site_title", SITE_WORDS_PATTERN)
    # Absent when the customer gave none: the script then opens the site with an empty tagline.
    tagline = text_field(payload, "tagline", SITE_WORDS_PATTERN) if "tagline" in payload else None
    site_url = text_field(payload, "site_url", SITE_URL_PATTERN)
    if len(name) > 64 or len(title) > SITE_TITLE_LIMIT or len(tagline or "") > TAGLINE_LIMIT:
        refuse("field-length")
    container = running_colour(host, slug, colour)
    outcome = host.runner(
        [
            host.paths.node,
            host.paths.owner_program,
            "--container",
            container,
            "--secrets-file",
            env_path(host, slug),
            "--name",
            name,
            "--site-url",
            site_url,
            "--site-title",
            title,
            *(["--tagline", tagline] if tagline is not None else []),
        ],
        None,
    )
    if outcome.returncode != 0:
        fail("owner", detail_of(outcome))
    return [outcome.stdout.strip()[:300] or "owner done"]


def stack_is_in_place(host: Host, slug: str) -> bool:
    """True when the compose file is a regular file, root's and closed to writes by others."""
    try:
        info = os.lstat(compose_path(host, slug))
    except OSError:
        return False
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == host.paths.root_uid
        and not stat.S_IMODE(info.st_mode) & 0o022
    )


def read_image_reference(host: Host) -> str | None:
    """Read the one image line `status` and `prefetch` take on stdin.

    Returns None for empty stdin, which is how a caller asks for no image. A line that is not one
    tenant digest reference, or that runs on past its newline, is refused by name and never echoed.
    """
    raw = host.stdin.read(IMAGE_LINE_LIMIT + 1)
    if raw == b"":
        return None
    if len(raw) > IMAGE_LINE_LIMIT:
        refuse("image-reference")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        refuse("image-reference")
    line = text[:-1] if text.endswith("\n") else text
    if IMAGE_REFERENCE_PATTERN.match(line) is None:
        refuse("image-reference")
    return line


def image_present(host: Host, reference: str) -> bool:
    """True when this host's local image store holds the reference. It makes no network call."""
    found = host.runner(
        [host.paths.docker, "image", "inspect", "--format={{.Id}}", reference], None
    )
    return found.returncode == 0


def step_status(host: Host, slug: str) -> list[str]:
    """Report how far one slug has got. With one image reference on stdin, also whether the host
    holds that image. Without it, the lines are exactly the slug's own."""
    check_register_dir(host)
    reference = read_image_reference(host)
    lines = claim_status_lines(host, slug)
    if reference is not None:
        lines.append(f"image={'yes' if image_present(host, reference) else 'no'}")
    return lines


def step_prefetch(host: Host, slug: str) -> list[str]:
    """Pull one tenant image by digest into the local store, with the registry read key.

    It changes no site, no pin and no stack: the image is only held, so a later `first-deploy`
    finds it on the host. The slug is checked by the request's shape alone. With the offline
    switch on, the request carries the image's proof, and the proof is checked before the pull.
    """
    if offline_switch_on(host):
        return prefetch_with_proof(host)
    reference = read_image_reference(host)
    if reference is None:
        refuse("image-reference")
    return pull_image(host, reference)


def pull_image(host: Host, reference: str) -> list[str]:
    pulled = host.runner(
        [
            host.paths.env,
            f"DOCKER_CONFIG={host.paths.registry_config}",
            host.paths.docker,
            "pull",
            "--quiet",
            reference,
        ],
        None,
        timeout=PREFETCH_TIMEOUT_SECONDS,
    )
    if pulled.returncode != 0:
        fail("pull", detail_of(pulled))
    return ["prefetch=done"]


# ----- the offline attestation proof, held by prefetch when the switch is on -----

# The switch is a file the role writes when `tenant_entry_offline_attestation` is true; its
# presence turns the proof on. Off by default: the request is then the one image line, as before.
OFFLINE_SWITCH_NAME: Final = "tenant-attestation/enabled"
RECORD_DIR_NAME: Final = "tenant-attestation"
PROOF_KEYS: Final = frozenset({"image", "manifest", "bundle"})


def offline_switch_on(host: Host) -> bool:
    return os.path.lexists(os.path.join(host.paths.etc_dir, OFFLINE_SWITCH_NAME))


def record_dir(host: Host) -> str:
    return os.path.join(host.paths.etc_dir, RECORD_DIR_NAME)


def decode_proof_part(value: object) -> bytes:
    """One base64 part of the proof, strictly decoded and never empty."""
    if not isinstance(value, str):
        refuse("proof-encoding")
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        refuse("proof-encoding")
    if not data:
        refuse("proof-missing")
    return data


def write_new_file(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def make_scratch(host: Host) -> str:
    """A scratch folder for one proof, inside the staging folder, cleared whatever happens."""
    os.makedirs(host.paths.staging_dir, mode=0o755, exist_ok=True)
    return tempfile.mkdtemp(prefix=".proof-", dir=host.paths.staging_dir)


def write_proof(folder: str, manifest: bytes, bundle: bytes) -> None:
    os.makedirs(folder, mode=0o755)
    try:
        write_new_file(os.path.join(folder, "manifest.json"), manifest)
        write_new_file(os.path.join(folder, "bundle.jsonl"), bundle)
    except OSError:
        fail("stage-proof")
    os.chmod(folder, 0o755)  # noqa: S103  # the verifier reads it as root; others only read.


def promote_proof(host: Host, scratch_root: str, digest: str) -> None:
    """Move a verified proof into the verifier's folder: the one step that replaces a held proof."""
    final = os.path.join(host.paths.staging_dir, digest)
    try:
        if os.path.lexists(final):
            shutil.rmtree(final)
        os.rename(os.path.join(scratch_root, digest), final)
    except OSError:
        fail("stage-proof")


def passing_record_held(host: Host, digest: str) -> bool:
    try:
        with open(os.path.join(record_dir(host), f"{digest}.json"), encoding="ascii") as handle:
            record = json.load(handle)
    except (OSError, ValueError):
        return False
    return isinstance(record, dict) and record.get("verdict") == "pass"


def write_proof_record(host: Host, digest: str, verdict: str, reason: str) -> None:
    """Record pass or fail for one digest, atomically, in the root-only record folder."""
    folder = record_dir(host)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    final = os.path.join(folder, f"{digest}.json")
    scratch = final + ".tmp"
    body = json.dumps(
        {"digest": f"sha256:{digest}", "verdict": verdict, "reason": reason}, sort_keys=True
    )
    if os.path.lexists(scratch):
        os.unlink(scratch)
    write_new_file(scratch, (body + "\n").encode("ascii"))
    os.replace(scratch, final)


def load_deploy_wrapper(host: Host, staging_dir: str) -> ModuleType:
    """The deploy wrapper, the one home of the offline verifier, loaded from its installed file.

    Its module constants are pointed at the folder this step verifies from, so the verifier reads
    what this step staged and no other place.
    """
    spec = importlib.util.spec_from_file_location("branchleft_deploy", host.paths.deploy_wrapper)
    if spec is None or spec.loader is None:
        fail("verifier-missing")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except OSError:
        fail("verifier-missing")
    setattr(module, "OFFLINE_STAGING_DIR", staging_dir)  # noqa: B010
    setattr(module, "OFFLINE_TRUSTED_ROOT", host.paths.trusted_root)  # noqa: B010
    setattr(module, "OFFLINE_OWNER_UID", host.paths.root_uid)  # noqa: B010
    setattr(module, "GH_BIN", host.paths.gh_bin)  # noqa: B010
    return module


def verify_proof(host: Host, image: str, staging_dir: str) -> None:
    """Verify the proof staged in `staging_dir` offline with the deploy verifier."""
    module = load_deploy_wrapper(host, staging_dir)
    signer = module.ATTESTED_IMAGES.get(image.partition("@")[0])
    if signer is None:
        refuse("proof-unknown-image")
    verify = module.verify_attestation_offline
    deploy_error: type[Exception] = module.DeployError
    try:
        verify(image, signer)
    except deploy_error:
        # The verifier's own message can name the artifact; the reason stays the fixed word.
        refuse("proof-verify")


def prefetch_with_proof(host: Host) -> list[str]:
    """`prefetch` with the proof: verify it in scratch, promote it only if it passed, then pull.

    A failing proof never replaces the proof or the pass record already held for its digest.

    Raises:
        RefusedError: the proof or the request is refused.
        FailedError: staging the proof failed.
    """
    payload = read_object(host)
    if "image" not in payload or "manifest" not in payload or "bundle" not in payload:
        refuse("proof-missing")
    if set(payload) != PROOF_KEYS:
        refuse("payload-keys")
    image = payload["image"]
    if not isinstance(image, str) or IMAGE_REFERENCE_PATTERN.fullmatch(image) is None:
        refuse("image-reference")
    digest = image.partition("@sha256:")[2]
    scratch_root: str | None = None
    try:
        try:
            manifest = decode_proof_part(payload["manifest"])
            bundle = decode_proof_part(payload["bundle"])
            if hashlib.sha256(manifest).hexdigest() != digest:
                refuse("proof-digest")
            scratch_root = make_scratch(host)
            write_proof(os.path.join(scratch_root, digest), manifest, bundle)
            verify_proof(host, image, scratch_root)
            promote_proof(host, scratch_root, digest)
        except RefusedError as error:
            if not passing_record_held(host, digest):
                write_proof_record(host, digest, "fail", error.reason)
            raise
    finally:
        if scratch_root is not None:
            shutil.rmtree(scratch_root, ignore_errors=True)
    write_proof_record(host, digest, "pass", "verified offline")
    return [f"attestation=pass digest=sha256:{digest}", *pull_image(host, image)]


GHOST_SERVICES = ("ghost-a", "ghost-b")
CONTAINER_HEALTH_FORMAT = (
    '{{index .Config.Labels "com.docker.compose.service"}}|'
    "{{with .State.Health}}{{.Status}}{{else}}none{{end}}|{{.Config.Image}}"
)


def ghost_status_lines(host: Host, slug: str) -> list[str]:
    """`health=` and `running=` for the slug's one running Ghost container.

    Each is its value only when exactly one running ghost-a or ghost-b container of the slug
    answers for it: health is `healthy` or `unhealthy`, running is the image digest. Anything
    else, including no container or two, is `unknown`, never a guess.
    """
    unknown = ["health=unknown", "running=unknown"]
    listed = host.runner(
        [
            host.paths.docker,
            "ps",
            "--quiet",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={slug}",
            "--filter",
            "status=running",
        ],
        None,
    )
    ids = listed.stdout.split()
    if listed.returncode != 0 or not ids or not all(CONTAINER_ID_PATTERN.match(i) for i in ids):
        return unknown
    inspected = host.runner(
        [host.paths.docker, "inspect", "--format", CONTAINER_HEALTH_FORMAT, *ids], None
    )
    if inspected.returncode != 0:
        return unknown
    rows = [line.split("|") for line in inspected.stdout.splitlines() if line.strip()]
    ghosts = [row for row in rows if len(row) == 3 and row[0] in GHOST_SERVICES]
    if len(ghosts) != 1:
        return unknown
    _service, health, image = ghosts[0]
    digest = image.partition("@")[2]
    return [
        f"health={health if health in ('healthy', 'unhealthy') else 'unknown'}",
        f"running={digest if DIGEST_PATTERN.match(digest) else 'unknown'}",
    ]


def claim_status_lines(host: Host, slug: str) -> list[str]:
    """The slug's own status lines, as `status` has always printed them, then the health and the
    digest of its one running Ghost container."""
    if not os.path.lexists(marker_path(host, slug)):
        return ["claimed-here=no", "health=unknown", "running=unknown"]
    marker = read_marker(host, marker_path(host, slug))
    port = marker["port"]
    return [
        "claimed-here=yes",
        f"uid={marker['uid']}",
        f"port_a={port}",
        f"port_b={port + 1}",
        f"port_health={port + 2}",
        f"port_front={port + 3}",
        f"volumes={'yes' if slug in list_claims(host) else 'no'}",
        f"secrets={'yes' if file_is_closed(host, env_path(host, slug)) else 'no'}",
        f"stack={'yes' if stack_is_in_place(host, slug) else 'no'}",
        f"enabled={'yes' if unit_enabled(host, slug) else 'no'}",
        f"slot={'yes' if os.path.lexists(slot_path(host, slug)) else 'no'}",
        f"unit={unit_state(host, slug)}",
        *ghost_status_lines(host, slug),
    ]


def unit_state(host: Host, slug: str) -> str:
    """Read the unit's state now, so a status after a deferred restart shows a later failure."""
    state = host.runner([host.paths.systemctl, "is-active", unit_name(slug)], None).stdout.strip()
    return state or "unknown"


def key_path(host: Host, slug: str, promotion: str, attempt: str) -> str:
    return os.path.join(host.paths.import_dir, f"{slug}.{promotion}.{attempt}.key")


def sidecar_path(host: Host, slug: str, promotion: str, attempt: str) -> str:
    return os.path.join(host.paths.import_dir, f"{slug}.{promotion}.{attempt}.json")


def check_import_dir(host: Host) -> None:
    """The import directory is a real directory, root's, mode 0700. Anything else stops."""
    try:
        info = os.lstat(host.paths.import_dir)
    except OSError:
        refuse("import-dir-unsafe")
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != host.paths.root_uid
        or stat.S_IMODE(info.st_mode) != IMPORT_DIR_MODE
    ):
        refuse("import-dir-unsafe")


def remove_key(host: Host, slug: str, promotion: str, attempt: str) -> None:
    """Destroy one key and its record. Nothing is left behind that could open a bundle."""
    for path in (
        key_path(host, slug, promotion, attempt),
        sidecar_path(host, slug, promotion, attempt),
    ):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)


def slug_records(host: Host, slug: str) -> list[str]:
    """The record files of one slug's keys: one for each promotion and attempt that holds a key."""
    prefix = f"{slug}."
    return [
        name
        for name in os.listdir(host.paths.import_dir)
        if name.startswith(prefix) and name.endswith(".json")
    ]


def write_sidecar(host: Host, path: str, record: Mapping[str, object]) -> None:
    """The record is written whole and renamed into place, so a reader never sees half of one."""
    data = (json.dumps(dict(record), sort_keys=True) + "\n").encode("utf-8")
    fd, temp = tempfile.mkstemp(dir=host.paths.import_dir, prefix=".sidecar-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)
        raise


def read_sidecar(host: Host, slug: str, promotion: str, attempt: str) -> dict[str, object] | None:
    """The record of one key, None when there is none, and a refusal when it is not sound."""
    path = sidecar_path(host, slug, promotion, attempt)
    if not os.path.lexists(path):
        return None
    if not file_is_closed(host, path):
        refuse("key-malformed")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(SIDECAR_LIMIT + 1)
        parsed: object = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (OSError, ValueError, RecursionError):
        refuse("key-malformed")
    if (
        len(raw) > SIDECAR_LIMIT
        or not isinstance(parsed, dict)
        or set(parsed) != SIDECAR_KEYS
        or parsed["slug"] != slug
        or parsed["promotion"] != promotion
        or parsed["attempt"] != attempt
        or not isinstance(parsed["public"], str)
        or AGE_PUBLIC_PATTERN.match(parsed["public"]) is None
        or not isinstance(parsed["expires"], int)
        or isinstance(parsed["expires"], bool)
    ):
        refuse("key-malformed")
    return parsed


def sweep_expired_keys(host: Host) -> None:
    """Remove every key past its expiry, every key with no record, and every unsound record.

    Runs before a key is used or made.
    """
    check_import_dir(host)
    now = int(time.time())
    for name in sorted(os.listdir(host.paths.import_dir)):
        if name.startswith("."):
            continue
        if name.endswith(".key") and not os.path.lexists(
            os.path.join(host.paths.import_dir, name[: -len(".key")] + ".json")
        ):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(host.paths.import_dir, name))
            continue
        if not name.endswith(".json"):
            continue
        parts = name[: -len(".json")].split(".")
        if (
            len(parts) != 3
            or SLUG_PATTERN.match(parts[0]) is None
            or PROMOTION_PATTERN.match(parts[1]) is None
            or ATTEMPT_PATTERN.match(parts[2]) is None
        ):
            continue
        slug, promotion, attempt = parts
        try:
            record = read_sidecar(host, slug, promotion, attempt)
        except RefusedError:
            remove_key(host, slug, promotion, attempt)
            continue
        if record is not None and cast(int, record["expires"]) <= now:
            remove_key(host, slug, promotion, attempt)


def require_age(host: Host) -> None:
    """age and age-keygen are installed on the host.

    A missing program is a refusal, not a failure.
    """
    try:
        outcome = host.runner([host.paths.age, "--version"], None)
    except FailedError:
        refuse("age-missing")
    if outcome.returncode != 0:
        refuse("age-missing")


def awaiting_path(host: Host, slug: str) -> str:
    return os.path.join(host.paths.awaiting_dir, f"{slug}.json")


def check_awaiting_dir(host: Host) -> None:
    """The awaiting directory is root's and private; created on first use, mode 0700."""
    path = host.paths.awaiting_dir
    if not os.path.lexists(path):
        os.mkdir(path, AWAITING_DIR_MODE)
        os.chmod(path, AWAITING_DIR_MODE)
    info = os.lstat(path)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != host.paths.root_uid
        or stat.S_IMODE(info.st_mode) != AWAITING_DIR_MODE
    ):
        refuse("record-unreadable")


def write_record(host: Host, slug: str, record: Mapping[str, object]) -> None:
    """Write the record whole, sync it, rename it into place, and sync the directory."""
    check_awaiting_dir(host)
    data = (json.dumps(dict(record), sort_keys=True) + "\n").encode("utf-8")
    fd, temp = tempfile.mkstemp(dir=host.paths.awaiting_dir, prefix=".record-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, awaiting_path(host, slug))
        dir_fd = os.open(host.paths.awaiting_dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)
        raise


def read_awaiting(host: Host, slug: str) -> dict[str, object] | None:
    """The slug's record: None when there is none; a refusal when it cannot be trusted."""
    path = awaiting_path(host, slug)
    if not os.path.lexists(path):
        return None
    if not file_is_closed(host, path):
        refuse("record-unreadable")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(AWAITING_LIMIT + 1)
        parsed: object = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (OSError, ValueError, RecursionError):
        refuse("record-unreadable")
    if (
        len(raw) > AWAITING_LIMIT
        or not isinstance(parsed, dict)
        or not AWAITING_KEYS <= set(parsed) <= AWAITING_KEYS | AWAITING_OPTIONAL_KEYS
        or ("published" in parsed and not isinstance(parsed["published"], bool))
        or ("passed_at" in parsed and not isinstance(parsed["passed_at"], str))
        or ("approval_id" in parsed and not isinstance(parsed["approval_id"], str))
        or ("approved_at" in parsed and not isinstance(parsed["approved_at"], str))
        or ("colour" in parsed and not isinstance(parsed["colour"], str))
        or ("resetting" in parsed and not isinstance(parsed["resetting"], str))
        or ("reset_counts" in parsed and not isinstance(parsed["reset_counts"], dict))
        or (
            "reset_newest" in parsed
            and parsed["reset_newest"] is not None
            and not isinstance(parsed["reset_newest"], str)
        )
        or (
            "site_newest" in parsed
            and parsed["site_newest"] is not None
            and not isinstance(parsed["site_newest"], str)
        )
        or parsed["slug"] != slug
        or not isinstance(parsed["promotion"], str)
        or PROMOTION_PATTERN.match(parsed["promotion"]) is None
        or parsed["state"] not in AWAITING_STATES
        or not isinstance(parsed["report"], list)
        or not all(isinstance(line, str) for line in parsed["report"])
    ):
        refuse("record-unreadable")
    return parsed


def require_awaiting(host: Host, slug: str, promotion: str) -> dict[str, object]:
    """The record a site may be imported into: this slug's, for this promotion, never removed."""
    record = read_awaiting(host, slug)
    if record is None:
        refuse("no-awaiting-record")
    if record["promotion"] != promotion:
        refuse("promotion-mismatch")
    return record


def step_await_import(host: Host, slug: str) -> list[str]:
    """Record that this site is made for a promotion, before its first deploy.

    Only for a claimed slug with no compose file yet: a site already deployed cannot take a record.
    The record moves from awaiting to passed later and is never removed.
    """
    payload = read_payload(host, frozenset({"promotion"}))
    promotion = text_field(payload, "promotion", PROMOTION_PATTERN)
    require_claimed(host, slug)
    if os.path.lexists(compose_path(host, slug)):
        refuse("already-deployed")
    record = read_awaiting(host, slug)
    if record is not None:
        if record["promotion"] == promotion:
            return [f"state={record['state']} promotion={promotion}"]
        refuse("awaiting-exists")
    write_record(
        host,
        slug,
        {
            "slug": slug,
            "promotion": promotion,
            "state": "awaiting",
            "report": [],
            "published": False,
        },
    )
    return [f"state=awaiting promotion={promotion}"]


# The tenant host's signature on its import-key answer, for the demo host to check
# "Who signs what". The signed bytes are the canonical JSON of these fields, as the demo host
# builds them. The answer is one line of base64 over the SSHSIG text, so it travels in one field.
TENANT_NAMESPACE: Final = "branchleft-tenant-import"
APPROVAL_PATTERN: Final = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
INSTANT_PATTERN: Final = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def step_import_sign(host: Host, slug: str) -> list[str]:
    """Sign this promotion's one import-key answer for the demo host, and print the signer and the
    signature. Only what the portal named is signed: the approval, the attempt, the expiry, the
    promotion, the recipient key already answered and the slug. Refuses unless the key exists."""
    require_enabled(host, slug)
    payload = read_payload(host, frozenset({"promotion", "attempt", "approval", "expires"}))
    promotion = text_field(payload, "promotion", PROMOTION_PATTERN)
    attempt = text_field(payload, "attempt", ATTEMPT_PATTERN)
    approval = text_field(payload, "approval", APPROVAL_PATTERN)
    expires = text_field(payload, "expires", INSTANT_PATTERN)
    if require_awaiting(host, slug, promotion)["state"] != "awaiting":
        refuse("record-passed")
    try:
        deadline = datetime.strptime(expires, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        refuse("bad-expiry")
    if deadline.timestamp() <= time.time():
        refuse("expired")
    check_import_dir(host)
    sweep_expired_keys(host)
    existing = read_sidecar(host, slug, promotion, attempt)
    if existing is None or not os.path.lexists(key_path(host, slug, promotion, attempt)):
        refuse("no-key")
    if not os.path.isfile(host.paths.signing_key):
        fail("sign-key-missing")
    message = json.dumps(
        {
            "approval_id": approval,
            "attempt_id": attempt,
            "expires_at": expires,
            "promotion_id": promotion,
            "recipient": cast(str, existing["public"]),
            "slug": slug,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    with tempfile.TemporaryDirectory(prefix="tenant-sign-", dir=host.paths.entry_dir) as directory:
        message_path = os.path.join(directory, "answer.json")
        with open(message_path, "wb") as handle:
            handle.write(message)
        try:
            outcome = host.runner(
                [
                    host.paths.ssh_keygen,
                    "-Y",
                    "sign",
                    "-f",
                    host.paths.signing_key,
                    "-n",
                    TENANT_NAMESPACE,
                    message_path,
                ],
                None,
            )
        except FailedError:
            fail("sign")
        if outcome.returncode != 0 or not os.path.isfile(message_path + ".sig"):
            fail("sign")
        with open(message_path + ".sig", "rb") as handle:
            armor = handle.read()
    encoded = base64.b64encode(armor).decode("ascii")
    return [f"signer={host.paths.signing_principal}", f"signature={encoded}"]


def step_import_status(host: Host, slug: str) -> list[str]:
    """Read-only: the slug's record state, for the controller to decide a publish. Never changes."""
    record = read_awaiting(host, slug)
    if record is None:
        return ["state=none"]
    return [f"state={record['state']} promotion={record['promotion']}"]


def step_import_key(host: Host, slug: str) -> list[str]:
    """Make this slug's one-time key for one promotion and attempt. Only the public half prints."""
    require_enabled(host, slug)
    payload = read_object(host)
    if not {"promotion", "attempt"} <= set(payload) <= {"promotion", "attempt", "approved_at"}:
        refuse("payload-keys")
    promotion = text_field(payload, "promotion", PROMOTION_PATTERN)
    attempt = text_field(payload, "attempt", ATTEMPT_PATTERN)
    approved = payload.get("approved_at")
    if approved is not None:
        approval_time(approved)
    awaiting = require_awaiting(host, slug, promotion)
    if awaiting["state"] != "awaiting":
        refuse("record-passed")
    check_import_dir(host)
    sweep_expired_keys(host)
    require_age(host)
    # The same promotion and attempt asked again gets the key it already made: the controller may
    # have died before it recorded the public half, and a refusal would hold the customer for the
    # key's whole life. The private half never leaves the host.
    existing = read_sidecar(host, slug, promotion, attempt)
    if existing is not None and os.path.lexists(key_path(host, slug, promotion, attempt)):
        return [cast(str, existing["public"])]
    # A live key is never replaced: another request's key would be destroyed. It stays until its
    # import uses it or it expires, whatever promotion or attempt it is for.
    if slug_records(host, slug):
        refuse("key-in-use")
    if approved is not None:
        write_record(host, slug, {**awaiting, "approved_at": approved})
    remove_key(host, slug, promotion, attempt)
    try:
        outcome = host.runner(
            [host.paths.age_keygen, "-o", key_path(host, slug, promotion, attempt)], None
        )
    except FailedError:
        fail("keygen")
    found = AGE_PUBLIC_LINE.search(outcome.stdout + "\n" + outcome.stderr)
    if (
        outcome.returncode != 0
        or found is None
        or AGE_PUBLIC_PATTERN.match(found.group(1)) is None
        or not file_is_closed(host, key_path(host, slug, promotion, attempt))
    ):
        remove_key(host, slug, promotion, attempt)
        fail("keygen")
    public = found.group(1)
    write_sidecar(
        host,
        sidecar_path(host, slug, promotion, attempt),
        {
            "slug": slug,
            "promotion": promotion,
            "attempt": attempt,
            "public": public,
            "expires": int(time.time()) + KEY_LIFETIME_SECONDS,
        },
    )
    return [public]


def take(host: Host, size: int, deadline: float) -> bytes:
    """Up to `size` bytes of the request, waiting no longer than the idle limit or the deadline.

    A pipe is read as it arrives, so a sender that goes quiet is refused. An in-memory stream has
    nothing to wait for.
    """
    stream = host.stdin
    try:
        descriptor = stream.fileno()
    except (OSError, ValueError):
        return stream.read(size)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        refuse("stream-total")
    ready, _, _ = select.select([descriptor], [], [], min(host.limits.idle_seconds, remaining))
    if not ready:
        refuse("stream-total" if time.monotonic() >= deadline else "stream-idle")
    return os.read(descriptor, size)


def read_import_header(host: Host, deadline: float) -> dict[str, object]:
    """The first line of the import stream: one JSON object, with the bundle's fields only."""
    line = bytearray()
    while True:
        piece = take(host, 1, deadline)
        if piece == b"":
            refuse("header-short")
        line += piece
        if piece == b"\n":
            break
        if len(line) > IMPORT_HEADER_LIMIT:
            refuse("header-too-large")
    try:
        parsed: object = json.loads(
            bytes(line[:-1]).decode("utf-8"), object_pairs_hook=_no_duplicate_keys
        )
    except (ValueError, RecursionError):
        refuse("header-json")
    if not isinstance(parsed, dict) or set(parsed) != IMPORT_HEADER_KEYS:
        refuse("header-keys")
    if parsed["colour"] not in ("a", "b"):
        refuse("field-colour")
    text_field(parsed, "promotion", PROMOTION_PATTERN)
    text_field(parsed, "attempt", ATTEMPT_PATTERN)
    text_field(parsed, "demo_origin", SITE_URL_PATTERN)
    text_field(parsed, "sha256", SHA256_HEX_PATTERN)
    length = parsed["length"]
    if (
        isinstance(length, bool)
        or not isinstance(length, int)
        or not 0 < length <= MAX_BUNDLE_BYTES
    ):
        refuse("field-length")
    return parsed


def receive_bundle(host: Host, header: Mapping[str, object], deadline: float) -> str:
    """Spool the encrypted bundle to the import directory as it arrives; return its path.

    Nothing is decrypted here and no lock is held. The copy is checked for length and digest before
    anything reads it, and it is removed unless it is checked.
    """
    check_import_dir(host)
    length = cast(int, header["length"])
    if host.limits.free_bytes(host.paths.import_dir) < length + host.limits.free_reserve:
        refuse("disk-full")
    descriptor, path = tempfile.mkstemp(
        dir=host.paths.import_dir, prefix=SPOOL_PREFIX, suffix=".age"
    )
    digest = hashlib.sha256()
    try:
        with os.fdopen(descriptor, "wb") as spool:
            received = 0
            while received < length:
                piece = take(host, min(STREAM_CHUNK_BYTES, length - received), deadline)
                if piece == b"":
                    refuse("stream-short")
                spool.write(piece)
                digest.update(piece)
                received += len(piece)
            if take(host, 1, deadline) != b"":
                refuse("stream-long")
        if not hmac.compare_digest(digest.hexdigest(), cast(str, header["sha256"])):
            refuse("stream-sha256")
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        raise
    return path


def receive_import(host: Host) -> Spooled:
    """Read the header and spool the bundle, all before the register's lock is taken."""
    deadline = time.monotonic() + host.limits.total_seconds
    header = read_import_header(host, deadline)
    return Spooled(receive_bundle(host, header, deadline), header)


def media_base_of(environment: Mapping[str, object]) -> str:
    """The base every media address of this site starts with, built as the platform builds it.

    The object-storage address, then the tenant's prefix when one is set. Read from the rendered
    environment and checked here; a request never supplies it.
    """
    address = environment.get(MEDIA_CDN_NAME) or environment.get(MEDIA_CDN_FALLBACK_NAME)
    prefix = environment.get(MEDIA_PREFIX_NAME) or environment.get(MEDIA_PREFIX_FALLBACK_NAME) or ""
    if not isinstance(address, str) or not isinstance(prefix, str):
        refuse("media-base")
    base = address.rstrip("/")
    tail = prefix.strip("/")
    if tail:
        base = f"{base}/{tail}"
    if MEDIA_BASE_PATTERN.match(base) is None:
        refuse("media-base")
    return base


def rendered_stack(host: Host, slug: str, colour: str, uid: int) -> tuple[str, str]:
    """The site's address and its media base, from the stack this host rendered, and nothing else.

    The stack must name the claim's uid as the user the site runs as.
    """
    if not stack_is_in_place(host, slug):
        refuse("stack-missing")
    try:
        with open(compose_path(host, slug), encoding="utf-8") as handle:
            document = json.loads(handle.read(STACK_FILE_LIMIT))
        service = document["services"][f"ghost-{colour}"]
        environment = service["environment"]
        user = service["user"]
    except (OSError, ValueError, KeyError, TypeError):
        refuse("stack-unreadable")
    if user != f"{uid}:{uid}":
        refuse("stack-user")
    site_url = environment.get("url")
    if not isinstance(site_url, str) or SITE_URL_PATTERN.match(site_url) is None:
        refuse("site-address")
    return site_url, media_base_of(environment)


def decrypt_bundle(host: Host, slug: str, promotion: str, attempt: str, ciphertext: bytes) -> bytes:
    """Decrypt with this key, in memory. A bundle made to another key is refused."""
    try:
        outcome = host.runner(
            [host.paths.age, "-d", "-i", key_path(host, slug, promotion, attempt)], ciphertext
        )
    except FailedError:
        refuse("decrypt-failed")
    if outcome.returncode != 0 or not outcome.stdout_bytes:
        refuse("decrypt-failed")
    return outcome.stdout_bytes


def report_lines(stdout: str) -> list[str]:
    """The program's report reduced to the counts and the number of uploads, never its addresses."""
    try:
        report: object = json.loads(stdout)
    except ValueError:
        fail("import", "report")
    if not isinstance(report, dict) or not isinstance(report.get("counts"), dict):
        fail("import", "report")
    counts = cast(dict[str, object], report["counts"])
    uploads = report.get("uploads")
    if not isinstance(uploads, dict) or any(
        not isinstance(counts.get(field), int) or isinstance(counts.get(field), bool)
        for field in ("posts", "pages", "members")
    ):
        fail("import", "report")
    return [
        f"counts posts={counts['posts']} pages={counts['pages']} members={counts['members']}",
        f"uploads {len(cast(dict[str, object], uploads))}",
    ]


def inside(host: Host, container: str, user: str, *command: str) -> Outcome:
    """One command in the site's container, as the tenant's uid, with no shell."""
    return host.runner([host.paths.docker, "exec", "-u", user, container, *command], None)


def require_runner(host: Host, container: str, user: str) -> None:
    """The site's image carries the program. An older image does not, and is refused."""
    try:
        present = inside(host, container, user, "test", "-f", IMPORT_RUNNER)
    except FailedError:
        refuse("runner-missing")
    if present.returncode != 0:
        refuse("runner-missing")


def marker_result(
    host: Host, container: str, user: str, header: Mapping[str, object]
) -> list[str] | None:
    """What the program's own start marker in the site says. None when there is no marker.

    The report lines when the marker says this promotion, attempt and bundle passed. A pass for
    another attempt or another bundle is refused `marker-other-attempt`: it is an earlier attempt's
    result and must not stand for this one. Any other marker is refused too: an import is never run
    over one, and never run again over a marker it cannot read.
    """
    try:
        present = inside(host, container, user, "test", "-f", IMPORT_MARKER)
    except FailedError:
        fail("marker")
    if present.returncode == 1:
        return None
    if present.returncode != 0:
        fail("marker")
    try:
        shown = inside(host, container, user, "cat", IMPORT_MARKER)
    except FailedError:
        fail("marker")
    if shown.returncode != 0:
        fail("marker")
    try:
        data: object = json.loads(shown.stdout)
    except ValueError:
        refuse("marker-present")
    if not isinstance(data, dict) or data.get("state") != "passed":
        refuse("marker-present")
    if data.get("promotion") != header["promotion"]:
        refuse("marker-present")
    if data.get("attempt") != header["attempt"] or data.get("sha256") != header["sha256"]:
        refuse("marker-other-attempt")
    try:
        return report_lines(shown.stdout)
    except FailedError:
        refuse("marker-present")


def stop_program(host: Host, container: str, user: str) -> None:
    """Stop the program in the container and prove it is gone. Anything else is a failed stop."""
    try:
        outcome = host.runner(
            [host.paths.docker, "exec", "-u", user, container, "sh", "-c", STOP_SCRIPT],
            None,
            timeout=IMPORT_STOP_SECONDS,
        )
    except FailedError:
        fail("stop")
    if outcome.returncode != 0:
        fail("stop")


def run_import(
    host: Host,
    container: str,
    user: str,
    header: Mapping[str, object],
    site_url: str,
    media_base: str,
    plaintext: bytes,
) -> list[str]:
    """Run the program in the container with the plaintext on its stdin.

    A run that does not finish, by timeout or termination, is stopped and proven stopped before this
    returns: the client's death does not stop the program inside.
    """
    finished = False
    try:
        outcome = host.runner(
            [
                host.paths.docker,
                "exec",
                "-i",
                "-u",
                user,
                container,
                "node",
                IMPORT_RUNNER,
                "--site-url",
                site_url,
                "--media-base",
                media_base,
                "--demo-address",
                cast(str, header["demo_origin"]),
                "--promotion",
                cast(str, header["promotion"]),
                "--attempt",
                cast(str, header["attempt"]),
                "--sha256",
                cast(str, header["sha256"]),
                "--bundle",
                "/dev/stdin",
                "--marker",
                IMPORT_MARKER,
            ],
            plaintext,
            timeout=IMPORT_TIMEOUT_SECONDS,
        )
        finished = True
    finally:
        if not finished:
            stop_program(host, container, user)
    if outcome.returncode != 0:
        refusal = RUNNER_REFUSAL.search(outcome.stderr)
        fail("import", f"step={refusal.group(1)}" if refusal else "")
    return report_lines(outcome.stdout)


def record_pass(
    host: Host,
    slug: str,
    promotion: str,
    attempt: str,
    awaiting: Mapping[str, object],
    lines: list[str],
    site_newest: datetime | None,
) -> list[str]:
    """Write the pass, then remove the key. A host that dies between them asks again.

    The site's newest change time is written with the pass, exactly as the site reported it, so a
    reset can tell any later change apart at the site's own resolution.
    """
    try:
        passed_at = datetime.fromtimestamp(time.time(), UTC).isoformat()
        newest_text = site_newest.isoformat() if site_newest is not None else None
        write_record(
            host,
            slug,
            {
                **awaiting,
                "state": "passed",
                "report": lines,
                "passed_at": passed_at,
                "site_newest": newest_text,
            },
        )
    except OSError:
        fail("record")
    remove_key(host, slug, promotion, attempt)
    return lines


def read_spooled(path: str) -> bytes:
    """The received bundle, still encrypted. Read only after its length and digest have passed."""
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        fail("spool")


def step_import(host: Host, slug: str) -> list[str]:
    """Import one promotion's bundle into the running colour, once.

    The bundle was received and checked before the lock was taken. Its key is removed after a pass.
    A pass the site's own marker holds is taken as the result, and nothing runs again.
    """
    bundle = host.bundle
    if bundle is None:
        fail("import", "bundle")
    claim = require_enabled(host, slug)
    check_import_dir(host)
    sweep_expired_keys(host)
    header = bundle.header
    promotion = cast(str, header["promotion"])
    attempt = cast(str, header["attempt"])
    awaiting = require_awaiting(host, slug, promotion)
    if awaiting["state"] == "publishing":
        refuse("publishing")
    if awaiting.get("resetting") is not None:
        refuse("reset-in-progress")
    if awaiting["state"] == "passed":
        # A repeated import after a pass changes nothing and returns what the pass recorded.
        remove_key(host, slug, promotion, attempt)
        return list(cast(list[str], awaiting["report"]))
    if read_sidecar(host, slug, promotion, attempt) is None or not file_is_closed(
        host, key_path(host, slug, promotion, attempt)
    ):
        refuse("key-missing")
    colour = cast(str, header["colour"])
    uid = claim["uid"]
    site_url, media_base = rendered_stack(host, slug, colour, uid)
    container = running_colour(host, slug, colour)
    user = f"{uid}:{uid}"
    require_runner(host, container, user)
    passed = marker_result(host, container, user, header)
    if passed is not None:
        newest = site_state(host, container, user)[1]
        return record_pass(host, slug, promotion, attempt, awaiting, passed, newest)
    # The colour is kept before the program runs, so a pass that never reaches its record can be
    # found in the site from the record alone.
    try:
        write_record(host, slug, {**awaiting, "colour": colour})
    except OSError:
        fail("record")
    plaintext = decrypt_bundle(host, slug, promotion, attempt, read_spooled(bundle.path))
    lines = run_import(host, container, user, header, site_url, media_base, plaintext)
    newest = site_state(host, container, user)[1]
    return record_pass(
        host, slug, promotion, attempt, {**awaiting, "colour": colour}, lines, newest
    )


def approval_time(value: object) -> datetime:
    """A timezone-aware ISO time of an approval, in whole seconds. Anything else is a bad payload.

    The signed approval time is whole seconds. A time sent with a fraction of a second (for example
    `2026-12-20T05:00:00.123Z`) is read as its whole second, so the comparisons below are made on
    the signed resolution and never on a fraction the signer did not sign.
    """
    if not isinstance(value, str) or len(value) > 64:
        refuse("bad-payload")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        refuse("bad-payload")
    if parsed.tzinfo is None:
        refuse("bad-payload")
    return parsed.replace(microsecond=0)


RESET_MAX_AGE_SECONDS: Final = 24 * 60 * 60
RESET_MAX_PAYLOAD: Final = 1024


def read_reset_payload(host: Host) -> dict[str, object]:
    """The reset's document: one JSON object of at most 1024 bytes; anything else is bad."""
    raw = host.stdin.read(RESET_MAX_PAYLOAD + 1)
    if len(raw) > RESET_MAX_PAYLOAD:
        refuse("bad-payload")
    try:
        parsed: object = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (ValueError, RecursionError):
        refuse("bad-payload")
    if not isinstance(parsed, dict):
        refuse("bad-payload")
    return parsed


def step_import_publishing(host: Host, slug: str) -> list[str]:
    """Record that this site is about to be published: passed becomes publishing, and never back.

    The controller calls this straight before the edge publishes the site. A repeat is answered the
    same way and writes nothing. The record is written and synced before the answer is given.
    """
    payload = read_reset_payload(host)
    if set(payload) != {"promotion", "approval_id"}:
        refuse("bad-payload")
    promotion = payload["promotion"]
    if not isinstance(promotion, str) or PROMOTION_PATTERN.match(promotion) is None:
        refuse("bad-payload")
    approval_id = payload["approval_id"]
    if not isinstance(approval_id, str) or not 0 < len(approval_id) <= 128:
        refuse("bad-payload")
    require_claimed(host, slug)
    record = read_awaiting(host, slug)
    if record is None:
        refuse("record-missing")
    if record["promotion"] != promotion:
        refuse("other-request")
    if record.get("resetting") is not None:
        refuse("reset-in-progress")
    if record["state"] == "awaiting":
        refuse("nothing-passed")
    if record["state"] == "passed":
        try:
            write_record(host, slug, {**record, "state": "publishing", "approval_id": approval_id})
        except OSError:
            fail("record")
    return [f"import-publishing promotion={promotion} state=publishing"]


def recorded_counts(record: Mapping[str, object]) -> dict[str, int]:
    """The counts the pass recorded from the report. A record without them is unreadable."""
    report = record.get("report")
    if isinstance(report, list):
        for line in report:
            found = RECORDED_COUNTS.match(line) if isinstance(line, str) else None
            if found is not None:
                return {name: int(found.group(i)) for i, name in enumerate(COUNT_NAMES, 1)}
    refuse("record-unreadable")


def recorded_pass_time(record: Mapping[str, object]) -> datetime:
    value = record.get("passed_at")
    if not isinstance(value, str):
        refuse("record-unreadable")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        refuse("record-unreadable")
    if parsed.tzinfo is None:
        refuse("record-unreadable")
    return parsed


def site_state(host: Host, container: str, user: str) -> tuple[dict[str, int], datetime | None]:
    """The site's own counts and newest change time, from its runner. Unclear refuses."""
    try:
        seen = inside(host, container, user, "node", IMPORT_RUNNER, "--site-state")
    except FailedError:
        refuse("site-unreadable")
    if seen.returncode != 0:
        refuse("site-unreadable")
    try:
        parsed: object = json.loads(seen.stdout)
    except ValueError:
        refuse("site-unreadable")
    if not isinstance(parsed, dict) or set(parsed) != {"counts", "newest", "hashes"}:
        refuse("site-unreadable")
    counts = parsed["counts"]
    if not isinstance(counts, dict) or set(counts) != set(COUNT_NAMES):
        refuse("site-unreadable")
    if not all(isinstance(counts[name], int) and counts[name] >= 0 for name in COUNT_NAMES):
        refuse("site-unreadable")
    hashes = parsed["hashes"]
    if not isinstance(hashes, dict) or not all(
        isinstance(table, str) and isinstance(digest, str) and SHA256_HEX.fullmatch(digest)
        for table, digest in hashes.items()
    ):
        refuse("site-unreadable")
    newest_raw = parsed["newest"]
    if newest_raw is None:
        return {name: counts[name] for name in COUNT_NAMES}, None
    if not isinstance(newest_raw, str):
        refuse("site-unreadable")
    try:
        newest = datetime.fromisoformat(newest_raw)
    except ValueError:
        refuse("site-unreadable")
    if newest.tzinfo is None:
        refuse("site-unreadable")
    return {name: counts[name] for name in COUNT_NAMES}, newest


RECORDED_COUNTS: Final = re.compile(r"counts posts=(\d+) pages=(\d+) members=(\d+)\Z")
# One table's content hash as the site runner writes it: a SHA-256 in lower-case hex.
SHA256_HEX: Final = re.compile(r"[0-9a-f]{64}")
COUNT_NAMES: Final = ("posts", "pages", "members")


def retire_slug_keys(host: Host, slug: str) -> None:
    """Delete every key and key record of one slug. Only a reset past every check calls it."""
    for name in os.listdir(host.paths.import_dir):
        if name.startswith(f"{slug}.") and name.endswith((".key", ".json")):
            os.unlink(os.path.join(host.paths.import_dir, name))


def count_map(value: object, refusal: str) -> dict[str, int]:
    """A counts object with exactly the site's count names, each a whole number; else refused."""
    if not isinstance(value, dict) or set(value) != set(COUNT_NAMES):
        refuse(refusal)
    counts: dict[str, int] = {}
    for name in COUNT_NAMES:
        number = value[name]
        if not isinstance(number, int) or number < 0:
            refuse(refusal)
        counts[name] = number
    return counts


def read_start_marker(host: Host, container: str, user: str) -> dict[str, object] | None:
    """The site's own start marker as an object, or None when there is none. Unreadable refuses."""
    try:
        present = inside(host, container, user, "test", "-f", IMPORT_MARKER)
    except FailedError:
        fail("marker")
    if present.returncode == 1:
        return None
    if present.returncode != 0:
        fail("marker")
    try:
        shown = inside(host, container, user, "cat", IMPORT_MARKER)
    except FailedError:
        fail("marker")
    if shown.returncode != 0:
        fail("marker")
    try:
        data: object = json.loads(shown.stdout)
    except ValueError:
        refuse("marker-present")
    if not isinstance(data, dict):
        refuse("marker-present")
    return cast(dict[str, object], data)


def stranded_pass(host: Host, slug: str, record: Mapping[str, object]) -> dict[str, object] | None:
    """The site's start marker when a pass for this request is in the site but not in the record.

    That is an import that stopped between the site's pass and the record saying so. The record
    kept the colour before the program ran, so the host knows where to look. None when there is no
    such pass, or no running unit of that colour to look in.
    """
    colour = record.get("colour")
    if not isinstance(colour, str):
        return None
    try:
        claim = require_enabled(host, slug)
        container = running_colour(host, slug, colour)
    except RefusedError:
        return None
    user = f"{claim['uid']}:{claim['uid']}"
    marker = read_start_marker(host, container, user)
    # The runner's marker: `passed` holds the counts the pass left, and is null until it has passed.
    if marker is None or not isinstance(marker.get("passed"), dict):
        return None
    if marker.get("promotion") != record["promotion"]:
        return None
    return marker


def step_import_reset(host: Host, slug: str) -> list[str]:
    """Empty this site's earlier import, when the host's own records say it is safe.

    The controller asks at the start of every attempt. Nothing imported for this request is the
    answer `state=none`, after the slug's keys are retired. A passed import is judged from the
    host's record: never published, for this request, approved later than the one that filled the
    site and not older than a day, and the site unchanged since the pass. An import that passed in
    the site but never reached its record is judged from the site's own start marker, against the
    counts the marker holds. A reset that stopped part way is finished by a repeat with the same
    approval, judged against the counts the first run recorded before it began to empty. The caller
    says nothing else. Refusals change nothing.
    """
    payload = read_reset_payload(host)
    if set(payload) != {"promotion", "approval_id", "approved_at"}:
        refuse("bad-payload")
    promotion = payload["promotion"]
    if not isinstance(promotion, str) or PROMOTION_PATTERN.match(promotion) is None:
        refuse("bad-payload")
    approval_id = payload["approval_id"]
    if not isinstance(approval_id, str) or not 0 < len(approval_id) <= 128:
        refuse("bad-payload")
    new_at = approval_time(payload["approved_at"])
    require_claimed(host, slug)
    record = read_awaiting(host, slug)
    if record is None:
        # No record: the host cannot tell a published site from one never imported, so it refuses.
        refuse("record-missing")
    if record["promotion"] != promotion:
        refuse("other-request")
    if record["state"] == "publishing":
        refuse("publishing")
    interrupted = record.get("resetting")
    if interrupted is not None and interrupted != approval_id:
        # A reset that began and stopped is finished by its own approval, and no other.
        refuse("reset-unfinished")
    marker: dict[str, object] | None = None
    if interrupted is None and record["state"] != "passed":
        marker = stranded_pass(host, slug, record)
        if marker is None:
            # Nothing was imported for this request, so there is nothing to empty. A failed attempt
            # may still hold its key: it is retired here, under the step's lock, before the answer.
            retire_slug_keys(host, slug)
            return [f"import-reset promotion={promotion} state=none"]
    if record.get("published") is not False:
        refuse("site-published")
    installed, _mail = installed_stack(host, slug)
    if installed.get(MAIL_TRANSPORT) == MAIL_TRANSPORT_SMTP:
        # Mail went live for this site: a second import could send the owner's mail.
        refuse("site-on-smtp")
    passed = record["state"] == "passed"
    if passed:
        recorded_count = recorded_counts(record)
        # A pass without its time is unreadable; the time itself is not compared.
        recorded_pass_time(record)
        recorded_newest = record.get("site_newest")
        if "site_newest" not in record or not (
            recorded_newest is None or isinstance(recorded_newest, str)
        ):
            # A pass recorded before the site's newest change time was kept cannot be checked.
            refuse("record-unreadable")
    if interrupted is None:
        recorded = record.get("approved_at")
        if not isinstance(recorded, str) or approval_time(recorded) >= new_at:
            refuse("approval-not-later")
        if time.time() - new_at.timestamp() > RESET_MAX_AGE_SECONDS:
            refuse("approval-expired")
    colour = record.get("colour")
    if not isinstance(colour, str):
        fail("reset", "colour")
    claim = require_enabled(host, slug)
    user = f"{claim['uid']}:{claim['uid']}"
    container = running_colour(host, slug, colour)
    require_runner(host, container, user)
    # The site's own answer: only `private` lets an import be emptied. Anything else refuses.
    try:
        seen = inside(host, container, user, "node", IMPORT_RUNNER, "--site-private")
    except FailedError:
        refuse("site-unreadable")
    if seen.returncode != 0 or seen.stdout not in ("private\n", "public\n"):
        refuse("site-unreadable")
    if seen.stdout == "public\n":
        refuse("site-public")
    if interrupted is None:
        # The second lock trusts no caller: the site must hold exactly what the pass recorded.
        counts, newest = site_state(host, container, user)
        if passed:
            newest_text = newest.isoformat() if newest is not None else None
            if counts != recorded_count or newest_text != recorded_newest:
                refuse("site-used")
        elif marker is not None and counts != count_map(marker.get("passed"), "marker-present"):
            refuse("site-used")
        # Written before anything is emptied, with the counts it was judged against.
        try:
            write_record(
                host,
                slug,
                {
                    **record,
                    "resetting": approval_id,
                    "reset_counts": counts,
                    "reset_newest": newest.isoformat() if newest is not None else None,
                },
            )
        except OSError:
            fail("reset", "record")
    else:
        # A repeat finishes the reset. The site may be partly empty now, so it is judged against
        # what the first run recorded before it began to empty. Emptying only removes rows, so it
        # cannot raise a count or move the newest change time forward. Either one moving means the
        # site was changed in between: a refusal the owner must decide, so it is named apart.
        snapshot = count_map(record.get("reset_counts"), "record-unreadable")
        if "reset_newest" not in record:
            refuse("record-unreadable")
        recorded_newest_text = record["reset_newest"]
        counts, newest = site_state(host, container, user)
        if any(counts[name] > snapshot[name] for name in COUNT_NAMES):
            refuse("reset-site-changed")
        if newest is not None and (
            recorded_newest_text is None
            or newest > datetime.fromisoformat(str(recorded_newest_text))
        ):
            refuse("reset-site-changed")
    # Every key of this slug is retired: the failed attempt's bundle is sealed to a key that is
    # gone, so it can never be imported, and the next attempt gets its key at once.
    retire_slug_keys(host, slug)
    try:
        outcome = inside(
            host, container, user, "node", IMPORT_RUNNER, "--reset", "--promotion", promotion
        )
    except FailedError:
        fail("reset")
    if outcome.returncode != 0:
        fail("reset")
    write_record(
        host,
        slug,
        {
            "slug": slug,
            "promotion": promotion,
            "state": "awaiting",
            "report": [],
            "published": False,
        },
    )
    return [f"import-reset promotion={promotion} state=awaiting"]


Step = Callable[[Host, str], list[str]]
STEPS: Final[dict[str, Step]] = {
    "status": step_status,
    "prefetch": step_prefetch,
    "claim": step_claim,
    "secrets": step_secrets,
    "stack": step_stack,
    "enable": step_enable,
    "key": step_key,
    "owner": step_owner,
    "restack": step_restack,
    "import-key": step_import_key,
    "import-sign": step_import_sign,
    "import": step_import,
    "await-import": step_await_import,
    "import-status": step_import_status,
    "import-reset": step_import_reset,
    "import-publishing": step_import_publishing,
}
VERBS: Final = frozenset(STEPS)


def serve(
    environ: Mapping[str, str],
    stdin: IO[bytes],
    out: IO[str],
    err: IO[str],
    *,
    paths: Paths,
    runner: Runner,
    log: Logger,
    limits: ImportLimits = ImportLimits(),
) -> int:
    """Run one request and return the exit code.

    An import's bundle is received first, with no lock held, so a sender that stalls holds nothing
    another tenant needs. The register's lock is taken for the step, and the spool is removed on
    every exit.
    """
    verb = slug = "-"
    host: Host | None = None
    try:
        verb, slug = parse_request(environ.get("SSH_ORIGINAL_COMMAND"))
        host = Host(paths, runner, stdin, limits)
        check_register_dir(host)
        if verb == "import":
            host.bundle = receive_import(host)
        lock_fd = os.open(
            os.path.join(paths.entry_dir, ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
        )
        try:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                log(f"verb={verb} slug={slug} result=busy")
                err.write("busy\n")
                return EXIT_BUSY
            lines = STEPS[verb](host, slug)
        finally:
            os.close(lock_fd)
    except RefusedError as refusal:
        log(f"verb={verb} slug={slug} result=refused reason={refusal.reason}")
        err.write(f"refused: {refusal.reason}\n")
        if refusal.detail:
            err.write(refusal.detail + "\n")
        return EXIT_REFUSED
    except FailedError as failure:
        log(f"verb={verb} slug={slug} result=failed step={failure.step}")
        err.write(f"failed: {failure.step}\n")
        if failure.detail:
            err.write(failure.detail + "\n")
        return EXIT_FAILED
    except Terminated:
        log(f"verb={verb} slug={slug} result=terminated")
        err.write("failed: terminated\n")
        return EXIT_FAILED
    finally:
        if host is not None and host.bundle is not None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(host.bundle.path)
    log(f"verb={verb} slug={slug} result=done")
    out.write("\n".join(lines) + "\n")
    return EXIT_DONE


def syslog_line(line: str) -> None:
    syslog.syslog(syslog.LOG_AUTH | syslog.LOG_INFO, line)


def main(
    argv: Sequence[str],
    environ: Mapping[str, str],
    stdin: IO[bytes],
    out: IO[str],
    err: IO[str],
    *,
    paths: Paths | None = None,
    runner: Runner = run_command,
    log: Logger = syslog_line,
    geteuid: Callable[[], int] = os.geteuid,
    limits: ImportLimits = ImportLimits(),
) -> int:
    """The program's one entry. Only `--from-ssh` is accepted, and only as root."""
    chosen = paths if paths is not None else Paths()
    if list(argv) != [SERVE_FLAG]:
        err.write(f"usage: branchleft-tenant-entry {SERVE_FLAG}\n")
        return EXIT_USAGE
    if geteuid() != chosen.root_uid:
        err.write("refused: not-root\n")
        return EXIT_REFUSED
    os.umask(0o077)
    previous = {number: signal.signal(number, on_termination) for number in TERMINATION_SIGNALS}
    try:
        return serve(environ, stdin, out, err, paths=chosen, runner=runner, log=log, limits=limits)
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


if __name__ == "__main__":
    syslog.openlog("branchleft-tenant-entry")
    sys.exit(main(sys.argv[1:], os.environ, sys.stdin.buffer, sys.stdout, sys.stderr))
