#!/usr/bin/python3
"""Pin a Compose stack to an image digest and restart it.

See branchleft_deploy.md, "Module overview".
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

CONFIG_DIR = "/etc/branchleft"
STACK_DIR = "/opt/branchleft"

# See branchleft_deploy.md, "DEPLOY_LOCK_TIMEOUT".
DEPLOY_LOCK_TIMEOUT = 1260.0
DEPLOY_LOCK_POLL_INTERVAL = 0.2

# Narrower than systemd's instance names: this is interpolated into a unit name and a path.
STACK_NAME = re.compile(r"\A[a-z][a-z0-9-]{0,31}\Z")

# Registry host and path, an optional tag, and a mandatory sha256 digest.
# `\A`/`\Z` not `^`/`$`: `$` also matches before a trailing newline.
IMAGE_REF = re.compile(
    r"\A[a-z0-9]+(?:[._-][a-z0-9]+)*"         # first path component
    r"(?::[0-9]+)?"                            # optional registry port
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"      # remaining path components
    r"(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?" # optional tag
    r"@sha256:[0-9a-f]{64}\Z"
)


class DeployError(Exception):
    """Raised for anything a caller could have avoided by passing valid input."""


def validate_stack_name(name: str) -> str:
    if not STACK_NAME.match(name):
        raise DeployError(f"invalid stack name: {name!r}")
    return name


def validate_image_ref(ref: str) -> str:
    if not IMAGE_REF.match(ref):
        raise DeployError(
            f"image reference must be digest-pinned (name@sha256:...), got {ref!r}"
        )
    return ref


# The host's copy of ghost-platform's scripts/verify-image-attestation.sh,
# installed by the deploy_verifier role. A pinned digest in test_branchleft_deploy.py
# holds the copy to this repo's file; ghost-platform's script carries the same change.
VERIFIER = "/usr/local/sbin/branchleft-verify-image"

ATTESTED_REPO = "branchLeft/ghost-platform"

# Each verified image -> the one workflow whose main-branch attestation it must carry. Adding one is a reviewed diff.
ATTESTED_IMAGES: dict[str, str] = {
    "ghcr.io/branchleft/ghost-tenant": f"{ATTESTED_REPO}/.github/workflows/registry-push.yml",
    "ghcr.io/branchleft/portal-apps": f"{ATTESTED_REPO}/.github/workflows/portal-apps-image.yml",
    "ghcr.io/branchleft/percona-server": f"{ATTESTED_REPO}/.github/workflows/percona-image.yml",
    # The website image, built and attested by branchLeft/website's own CI workflow.
    "ghcr.io/branchleft/website": "branchLeft/website/.github/workflows/ci.yml",
    "ghcr.io/branchleft/mysqld-exporter": f"{ATTESTED_REPO}/.github/workflows/mysqld-exporter-image.yml",
    # The certificate check beside the tenant edge's Caddy (hetzner/edge-t/stack/compose.override.yml.j2).
    "ghcr.io/branchleft/odask": f"{ATTESTED_REPO}/.github/workflows/odask-image.yml",
    # The two ActivityPub images, both pushed and attested by one workflow in ghost-platform.
    "ghcr.io/branchleft/activitypub": f"{ATTESTED_REPO}/.github/workflows/activitypub-image.yml",
    "ghcr.io/branchleft/activitypub-migrate": f"{ATTESTED_REPO}/.github/workflows/activitypub-image.yml",
}

# Reviewed exemptions: images a stack may deploy unattested. Keyed by stack; each entry is a gap.
UNATTESTED_STACK_IMAGES: dict[str, frozenset[str]] = {
    "publicpress-website": frozenset({"ghcr.io/branchleft/publicpress-website"}),
    # The CrowdSec sidecar beside the edge image: third-party, and nothing here builds it.
    "edge": frozenset({"ghcr.io/branchleft/edge-caddy", "docker.io/crowdsecurity/crowdsec"}),
    "db": frozenset({"mysql"}),
    # The control-plane stack's database and identity provider are third-party sidecars beside its
    # registered portal-apps image. No workflow here signs either.
    "control-plane": frozenset({"docker.io/library/postgres", "ghcr.io/zitadel/zitadel"}),
    # The spool stack pins mailgun-shim, which no workflow attests yet. Remove this row
    # when the image is registered in ATTESTED_IMAGES (a signing workflow for it exists).
    "mail-spool": frozenset({"ghcr.io/branchleft/mailgun-shim"}),
}

# Pinned gh's install dir and the empty root-only verifier home. Neither is on PATH; the empty home
# keeps root's ~/.config/gh from becoming an ambient credential.
VERIFIER_GH_DIR = "/usr/local/libexec/branchleft-verifier"
VERIFIER_HOME = "/var/lib/branchleft/verifier-home"

# Offline verification (no outbound access). The trusted root is placed from a reviewed file; where it exists there is no registry fallback.
OFFLINE_TRUSTED_ROOT = "/etc/branchleft/attestation/trusted_root.jsonl"
OFFLINE_STAGING_DIR = "/var/lib/branchleft/attestations"
OFFLINE_OWNER_UID = 0
# A bundle is about 11 kB and an image manifest about 7 kB. The trusted root is about 34 kB.
OFFLINE_FILE_LIMIT = 4 * 1024 * 1024
GH_BIN = f"{VERIFIER_GH_DIR}/gh"
ATTESTED_SOURCE_REF = "refs/heads/main"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"

# gh's no-credential refusal always names the login command; the verifier passes its stderr on.
_NEEDS_LOGIN = re.compile(r"gh auth login")

# Registry read key's docker config dir, placed by the owner; branchleft-compose@.service uses the same path. Absent means anonymous.
REGISTRY_DOCKER_CONFIG = "/etc/branchleft/registry/docker"

# What a registry says when it will not serve the client. Whole words only, so a digest cannot match.
_REGISTRY_REFUSED = re.compile(
    r"\b(?:unauthori[sz]ed|denied|authentication required)\b", re.IGNORECASE
)


def verifier_env() -> dict[str, str]:
    """The verifier's whole environment. Nothing inherited; no GitHub API credential."""
    return {
        "PATH": f"{VERIFIER_GH_DIR}:/usr/bin:/bin",
        "HOME": VERIFIER_HOME,
        "GH_CONFIG_DIR": VERIFIER_HOME,
        "XDG_CONFIG_HOME": VERIFIER_HOME,
        "DOCKER_CONFIG": REGISTRY_DOCKER_CONFIG,
        "GH_PROMPT_DISABLED": "1",
        "GH_NO_UPDATE_NOTIFIER": "1",
        "LC_ALL": "C",
        "VERIFY_PLAIN_ERRORS": "1",
    }


def attested_name(image: str) -> str:
    """The register key for a validated reference: host and path, without tag or port."""
    first, slash, rest = image.partition("@")[0].partition("/")
    # A port is a spelling only on a dotted host or localhost; `prom:5000/x` is another registry.
    if slash and ":" in first and "." not in first and first.partition(":")[0] != "localhost":
        return first + slash + rest.partition(":")[0]
    return first.partition(":")[0] + slash + rest.partition(":")[0]


# A register signer is `owner/repo/.github/workflows/<file>`; its first two parts are the repository.
_SIGNER = re.compile(r"(?P<repo>[A-Za-z0-9._-]+/[A-Za-z0-9._-]+)/\.github/workflows/[^/\s]+")


def attested_repo(signer: str) -> str:
    """The repository owning a register signer. A malformed signer stops the deploy; no guessing."""
    found = _SIGNER.fullmatch(signer)
    if found is None:
        raise DeployError(f"register signer is not owner/repo/.github/workflows/<file>: {signer!r}")
    return found.group("repo")


def offline_verifier_env() -> dict[str, str]:
    """The offline verifier's environment: verifier_env() without the registry key."""
    env = verifier_env()
    del env["DOCKER_CONFIG"]
    del env["VERIFY_PLAIN_ERRORS"]
    return env


def _refuse_offline(image: str, why: str) -> DeployError:
    return DeployError(
        f"cannot verify {image} offline: {why}; refusing to deploy it. This host holds a "
        "trusted root, so it never reads an attestation from the registry"
    )


def _check_offline_directory(image: str, path: str) -> None:
    try:
        info = os.lstat(path)
    except OSError:
        raise _refuse_offline(image, f"the directory {path} is not staged") from None
    if not stat.S_ISDIR(info.st_mode):
        raise _refuse_offline(image, f"{path} is not a directory (a link is refused)")
    if info.st_uid != OFFLINE_OWNER_UID or info.st_mode & 0o022:
        raise _refuse_offline(
            image, f"{path} is not owned by the trusted account or is group or world writable"
        )


def _read_offline_file(image: str, path: str) -> bytes:
    """Read one staged file: a plain, trusted, bounded regular file. Opened without following links."""
    name = os.path.basename(path)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise _refuse_offline(image, f"{name} is not staged at {path}, or is a link") from None
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise _refuse_offline(image, f"{name} is not a regular file")
        if info.st_nlink != 1:
            raise _refuse_offline(image, f"{name} is hard linked")
        if info.st_uid != OFFLINE_OWNER_UID:
            raise _refuse_offline(image, f"{name} is not owned by the trusted account")
        if info.st_mode & 0o022:
            raise _refuse_offline(image, f"{name} is group or world writable")
        if info.st_size > OFFLINE_FILE_LIMIT:
            raise _refuse_offline(image, f"{name} is larger than {OFFLINE_FILE_LIMIT} bytes")
        data = handle.read(OFFLINE_FILE_LIMIT + 1)
    if not data:
        raise _refuse_offline(image, f"{name} is empty")
    if len(data) > OFFLINE_FILE_LIMIT:
        raise _refuse_offline(image, f"{name} is larger than {OFFLINE_FILE_LIMIT} bytes")
    return data


def verify_attestation_offline(image: str, signer: str, *, run=subprocess.run) -> None:
    """Verify an image from its staged bundle and manifest, with no network. The manifest must hash to the digest."""
    digest = image.partition("@")[2].partition(":")[2]
    trusted_root_dir = os.path.dirname(OFFLINE_TRUSTED_ROOT)
    _check_offline_directory(image, trusted_root_dir)
    root_bytes = _read_offline_file(image, OFFLINE_TRUSTED_ROOT)
    _check_offline_directory(image, OFFLINE_STAGING_DIR)
    staged = os.path.join(OFFLINE_STAGING_DIR, digest)
    _check_offline_directory(image, staged)
    manifest = _read_offline_file(image, os.path.join(staged, "manifest.json"))
    bundle = _read_offline_file(image, os.path.join(staged, "bundle.jsonl"))
    if hashlib.sha256(manifest).hexdigest() != digest:
        raise _refuse_offline(image, "the staged manifest does not hash to the image digest")

    with tempfile.TemporaryDirectory(prefix="branchleft-attest-") as private:
        files = {"manifest.json": manifest, "bundle.jsonl": bundle, "trusted_root.jsonl": root_bytes}
        for filename, content in files.items():
            Path(private, filename).write_bytes(content)
        argv = [
            GH_BIN,
            "attestation",
            "verify",
            os.path.join(private, "manifest.json"),
            "--bundle",
            os.path.join(private, "bundle.jsonl"),
            "--custom-trusted-root",
            os.path.join(private, "trusted_root.jsonl"),
            "--repo",
            attested_repo(signer),
            "--signer-workflow",
            signer,
            "--source-ref",
            ATTESTED_SOURCE_REF,
            "--cert-oidc-issuer",
            OIDC_ISSUER,
            "--deny-self-hosted-runners",
        ]
        try:
            result = run(
                argv,
                check=False,
                capture_output=True,
                text=True,
                env=offline_verifier_env(),
                stdin=subprocess.DEVNULL,
            )
        except OSError as error:
            raise DeployError(
                f"could not run {GH_BIN} ({error}); refusing to deploy {image} "
                "without verifying its attestation"
            ) from None
    if result.returncode != 0 and _NEEDS_LOGIN.search(result.stderr or ""):
        raise DeployError(
            "the host verifier needs GitHub credentials this host does not hold; "
            "the deploy is refused; see branchleft_deploy.md"
        )
    if result.returncode != 0:
        raise DeployError(
            f"{image} is not attested by {signer} on {ATTESTED_SOURCE_REF} in the staged "
            "bundle; refusing to deploy it. The bundle may be altered, for another artifact, "
            "or signed by another workflow"
        )
    print(f"branchleft-deploy: verified {image} attested by {signer} (offline)", file=sys.stderr)


# Third-party images delivered by push and checked by digest. Rendered by deploy_tooling from ansible/checks/third_party_images.yml.
THIRD_PARTY_IMAGES = "/etc/branchleft/third_party_images.json"
THIRD_PARTY_FILE_LIMIT = 256 * 1024


def push_image_rows(path: str | None = None) -> frozenset[str]:
    """Image references delivered by push, read as root-owned data. A missing file means no rows; any other defect is refused."""
    path = THIRD_PARTY_IMAGES if path is None else path
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return frozenset()
    except OSError as error:
        raise DeployError(
            f"{path} cannot be opened ({error.strerror or error}) or is a link; refusing a "
            "third-party image without its push row"
        ) from None
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise DeployError(f"{path} is not a regular file; refusing a third-party image")
        if info.st_nlink != 1:
            raise DeployError(f"{path} is hard linked; refusing a third-party image")
        if info.st_uid != OFFLINE_OWNER_UID:
            raise DeployError(f"{path} is not owned by root; refusing a third-party image")
        if info.st_mode & 0o022:
            raise DeployError(f"{path} is group or world writable; refusing a third-party image")
        if info.st_size > THIRD_PARTY_FILE_LIMIT:
            raise DeployError(f"{path} is larger than {THIRD_PARTY_FILE_LIMIT} bytes; refusing a third-party image")
        data = handle.read(THIRD_PARTY_FILE_LIMIT + 1)
    if len(data) > THIRD_PARTY_FILE_LIMIT:
        raise DeployError(f"{path} is larger than {THIRD_PARTY_FILE_LIMIT} bytes; refusing a third-party image")
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise DeployError(f"{path} is not JSON; refusing a third-party image") from None
    rows = document.get("images") if isinstance(document, dict) else None
    if not isinstance(rows, list):
        raise DeployError(f"{path} has no images list; refusing a third-party image")
    images: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("image"), str):
            raise DeployError(f"{path} has a row that is not {{'image': ...}}; refusing a third-party image")
        images.add(row["image"])
    return frozenset(images)


def verify_attestation(image: str, *, stack: str, run=subprocess.run) -> bool:
    """Verify a registered image's attestation before anything touches the host.

    Returns True when verified, False when UNATTESTED_STACK_IMAGES exempts it for this stack.
    Raises DeployError for an unregistered image or any failed verification. No argument,
    environment variable or stack setting skips this; it fails closed, with no unverified fallback.
    """
    name = attested_name(image)
    signer = ATTESTED_IMAGES.get(name)
    if signer is None:
        if name in UNATTESTED_STACK_IMAGES.get(stack, frozenset()):
            return False
        if image in push_image_rows():
            print(
                f"branchleft-deploy: {image} is a third-party image delivered by push and "
                "checked by its digest; it is not attested",
                file=sys.stderr,
            )
            return False
        raise DeployError(
            f"{name} is not a registered image and stack {stack!r} has no reviewed "
            f"exemption for it; refusing to deploy {image} without verifying its "
            "attestation. Registering an image, or exempting it for a stack, is a "
            "reviewed change to branchleft_deploy.py"
        )
    # The verifier takes registry/name@digest only, however the image was spelled.
    canonical = f"{name}@{image.partition('@')[2]}"
    if os.path.lexists(OFFLINE_TRUSTED_ROOT):
        verify_attestation_offline(canonical, signer, run=run)
        return True
    try:
        result = run(
            [VERIFIER, canonical, attested_repo(signer), signer, "--bundle-from-oci"],
            check=False,
            capture_output=True,
            text=True,
            env=verifier_env(),
            stdin=subprocess.DEVNULL,
        )
    except OSError as error:
        raise DeployError(
            f"could not run {VERIFIER} ({error}); refusing to deploy {image} "
            "without verifying its attestation"
        ) from None
    if result.returncode != 0 and _NEEDS_LOGIN.search(result.stderr or ""):
        raise DeployError(
            "the host verifier needs GitHub credentials this host does not hold; "
            "the deploy is refused; see branchleft_deploy.md"
        )
    if result.returncode != 0 and _REGISTRY_REFUSED.search(result.stderr or ""):
        raise DeployError(
            f"the registry refused to serve {name} to this host (unauthorised); the "
            f"registry read key in {REGISTRY_DOCKER_CONFIG} is missing, expired or "
            "lacks read:packages; the deploy is refused; see branchleft_deploy.md"
        )
    if result.returncode != 0:
        raise DeployError(
            f"{image} is not attested by {signer} on refs/heads/main; refusing to "
            "deploy it. The image may be unsigned, signed by another workflow, or "
            "not the digest that was published"
        )
    print(f"branchleft-deploy: verified {image} attested by {signer}", file=sys.stderr)
    return True


def image_env_path(stack: str, config_dir: str = CONFIG_DIR) -> str:
    return os.path.join(config_dir, f"{stack}.image.env")


def compose_file_path(stack: str, stack_dir: str = STACK_DIR) -> str:
    return os.path.join(stack_dir, stack, "compose.yml")


ATTESTATION_RECORD_FOLDER = "tenant-attestation"
CUSTOMER_SITE_IMAGE = "ghcr.io/branchleft/ghost-tenant"
ATTESTATION_SWITCH = "tenant-attestation/enabled"


CUSTOMER_SITE_REFERENCE = re.compile(re.escape(CUSTOMER_SITE_IMAGE) + r"@sha256:[0-9a-f]{64}")


def repository_name(image: str) -> str:
    """The repository of a reference: host without port, then path; no tag or digest."""
    name = image.partition("@")[0]
    host, _, path = name.partition("/")
    if ":" in path.rpartition("/")[2]:
        path = path.rpartition(":")[0]
    return f"{host.partition(':')[0]}/{path}"


def require_passing_record(image: str, *, config_dir: str = CONFIG_DIR) -> None:
    """With the offline switch on, refuse unless this digest has a passing record (written by prefetch).

    Off means pass-through. Refusals name their reason: no-record, record-unreadable,
    record-other-digest or record-failed.
    """
    if not os.path.lexists(os.path.join(config_dir, ATTESTATION_SWITCH)):
        return
    if repository_name(image) != CUSTOMER_SITE_IMAGE:
        # prefetch writes a record only for the customer site image; no other image is gated.
        return
    if CUSTOMER_SITE_REFERENCE.fullmatch(image) is None:
        raise DeployError(
            f"reference-not-canonical: {image} is not {CUSTOMER_SITE_IMAGE}@sha256:<64 hex>; "
            "the customer site is gated by its digest only"
        )
    digest = image.partition("@sha256:")[2]
    path = os.path.join(config_dir, ATTESTATION_RECORD_FOLDER, f"{digest}.json")
    if not os.path.lexists(path):
        raise DeployError(f"no-record: {image} has no attestation record; refusing to deploy it")
    try:
        if os.path.islink(path):
            raise OSError("a link")
        with open(path, encoding="utf-8") as handle:
            record = json.load(handle)
    except (OSError, ValueError):
        raise DeployError(
            f"record-unreadable: the attestation record for {image} cannot be read"
        ) from None
    if not isinstance(record, dict) or record.get("digest") != f"sha256:{digest}":
        raise DeployError(f"record-other-digest: the attestation record is not for {image}")
    if record.get("verdict") != "pass":
        raise DeployError(
            f"record-failed: the attestation for {image} did not pass; refusing to deploy it"
        )


def deploy_lock_path(stack: str, config_dir: str = CONFIG_DIR) -> str:
    return os.path.join(config_dir, f"{stack}.deploy.lock")


@contextlib.contextmanager
def stack_deploy_lock(
    stack: str,
    config_dir: str = CONFIG_DIR,
    *,
    timeout: float = DEPLOY_LOCK_TIMEOUT,
    poll_interval: float = DEPLOY_LOCK_POLL_INTERVAL,
    now=time.monotonic,
    sleep=time.sleep,
):
    """Exclusive lock around one stack's read-modify-write-restart sequence."""
    path = deploy_lock_path(stack, config_dir)
    lock_fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        deadline = now() + timeout
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as error:
                if error.errno not in (errno.EWOULDBLOCK, errno.EAGAIN):
                    raise
                if now() >= deadline:
                    raise DeployError(
                        f"could not acquire the deploy lock for {stack!r} "
                        f"within {timeout:g}s ({path}). Another "
                        "branchleft-deploy invocation for this stack is still "
                        "holding it and is alive right now -- flock releases "
                        "the instant its holder's process exits (clean exit, "
                        "crash, or kill), so this is not a stale lock file to "
                        "delete. This does not mean that process has hung: "
                        f"{timeout:g}s is sized for the slowest legitimate "
                        "restart this lock guards, so a holder still running "
                        "is at least as likely to be a normal slow pull or "
                        "health-check wait as a stuck one. Check what it is "
                        "doing -- `journalctl -u "
                        f"branchleft-compose@{stack}` and `docker compose -p "
                        f"{stack} ps` -- before deciding whether to wait "
                        "longer or intervene"
                    ) from None
                sleep(poll_interval)
        try:
            yield
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)


def read_current_image(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as handle:
            content = handle.read()
    except FileNotFoundError:
        return None
    for line in content.splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "IMAGE":
            # An empty assignment is not a pin: returning "" would make rollback restore an unstartable file.
            return value.strip() or None
    return None


# `${IMAGE}` and `${IMAGE:?message}` only: both fail closed. `${IMAGE:-default}` fails open.
IMAGE_PIN_REFERENCE = re.compile(r"\$\{IMAGE(?::\?[^}]*)?\}")

# The fail-open forms, named so the error is not the vaguer "does not resolve its image".
IMAGE_FALLBACK_REFERENCE = re.compile(r"\$\{IMAGE:[-+=][^}]*\}|\$IMAGE(?![A-Za-z0-9_])")

# YAML begins a comment at a `#` that starts the line or follows whitespace.
_COMMENT = re.compile(r"(?:^|\s)#")


def strip_yaml_comments(compose_text: str) -> str:
    """Drop commented-out text so commentary cannot be read as configuration."""
    kept = []
    for line in compose_text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        comment = _COMMENT.search(line)
        kept.append(line[: comment.start()] if comment else line)
    return "\n".join(kept)


def resolves_image_from_env(compose_text: str) -> bool:
    """Whether a Compose file substitutes the pin this script writes. Shared with the invariant test."""
    return bool(IMAGE_PIN_REFERENCE.search(strip_yaml_comments(compose_text)))


def has_fail_open_image_reference(compose_text: str) -> bool:
    """Whether a Compose file reaches for IMAGE in a form that survives an empty pin."""
    return bool(IMAGE_FALLBACK_REFERENCE.search(strip_yaml_comments(compose_text)))


class ComposeParseError(AssertionError):
    """A line under `services:` this parser cannot classify."""


# Kept apart: "no healthcheck key" and "healthcheck that turns the probe off" mean opposite things.
ABSENT, DECLARED, DISABLED = "absent", "declared", "disabled"

# A top-level key (column 0). Quoted and spaced spellings are matched: a missed `services:` would leave the rest unread.
_TOP_LEVEL_KEY = re.compile(r"""\A(?P<quote>["']?)(?P<key>[A-Za-z0-9_.-]+)(?P=quote)\s*:""")

# A service name at Compose's two-space nesting. Fixed indent, so a service at the wrong depth is not silently counted.
_SERVICE_INDENT = 2
_SERVICE_HEADER = re.compile(rf"\A {{{_SERVICE_INDENT}}}([A-Za-z0-9][A-Za-z0-9_.-]*):\s*\Z")

# The healthcheck key and any inline value: `healthcheck: {disable: true}` switches the check off.
_HEALTHCHECK_INDENT = 4
_HEALTHCHECK_HEADER = re.compile(rf"\A {{{_HEALTHCHECK_INDENT}}}healthcheck:(?P<inline>.*)\Z")

# The two ways Compose switches a healthcheck off. Both keep the key, so a key-only check misreads them as declared.
_HEALTHCHECK_DISABLED = re.compile(r"\bdisable:\s*(?:true|yes|on)\b", re.IGNORECASE)
_HEALTHCHECK_TEST_NONE = re.compile(
    r"""\btest:\s*(?:\[\s*)?["']?NONE["']?\s*\]?\s*(?=[,}]|\Z)"""
    r"""|\A\s*-\s*["']?NONE["']?\s*\Z"""
)


def healthcheck_states(compose_text: str) -> dict[str, str]:
    """Every service in `services:`, mapped to `ABSENT`, `DECLARED` or `DISABLED`."""
    states: dict[str, str] = {}
    current: str | None = None
    in_services = False
    healthcheck_block_of: str | None = None
    for raw in strip_yaml_comments(compose_text).splitlines():
        if not raw.strip():
            continue
        top_level = _TOP_LEVEL_KEY.match(raw)
        if top_level:
            in_services = top_level.group("key") == "services"
            current = None
            healthcheck_block_of = None
            continue
        if not in_services:
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent <= _SERVICE_INDENT:
            header = _SERVICE_HEADER.match(raw)
            if header is None:
                raise ComposeParseError(
                    f"cannot read {raw!r} as a service header. Every key directly "
                    "under `services:` must be a bare `  name:` on its own line."
                )
            current = header.group(1)
            states[current] = ABSENT
            healthcheck_block_of = None
            continue
        if current is None:
            raise ComposeParseError(
                f"{raw!r} is nested under `services:` at indent {indent} with no "
                "service header above it. Compose services nest at two spaces; a "
                "different depth means this parser is reading a shape it was not "
                "written for."
            )
        if healthcheck_block_of is not None and indent <= _HEALTHCHECK_INDENT:
            healthcheck_block_of = None
        header = _HEALTHCHECK_HEADER.match(raw)
        if header:
            inline = header.group("inline")
            states[current] = (
                DISABLED
                if _HEALTHCHECK_DISABLED.search(inline) or _HEALTHCHECK_TEST_NONE.search(inline)
                else DECLARED
            )
            healthcheck_block_of = current
            continue
        if healthcheck_block_of is not None and (
            _HEALTHCHECK_DISABLED.search(raw) or _HEALTHCHECK_TEST_NONE.search(raw)
        ):
            states[healthcheck_block_of] = DISABLED
    return states


# Services whose image carries its own HEALTHCHECK. Listed, not detected.
IMAGE_PROVIDED_HEALTHCHECK: dict[tuple[str, str], str] = {
    ("monitoring", "cadvisor"): (
        "ghcr.io/google/cadvisor ships HEALTHCHECK CMD-SHELL /usr/bin/healthcheck.sh. "
        "Left to the image rather than restated here: a Compose-level healthcheck "
        "replaces the image's outright, so restating it would swap a probe cAdvisor "
        "maintains for one this repository would have to."
    ),
}

# Reviewed gaps with no health signal: `deploy()` warns rather than refuses. Growing this is a reviewed diff.
KNOWN_UNHEALTHCHECKED_SERVICES: frozenset[tuple[str, str]] = frozenset(
    {
        # branchLeft/website, deploy/compose.yml.
        ("website", "website-metrics"),
    }
)


def health_signal_gaps(stack: str, compose_text: str) -> tuple[list[str], list[str]]:
    """`(refused, warned)` services with no health signal, each as `service (state)`."""
    refused, warned = [], []
    for service, state in healthcheck_states(compose_text).items():
        if state == DECLARED or (stack, service) in IMAGE_PROVIDED_HEALTHCHECK:
            continue
        gap = f"{service} ({state})"
        if (stack, service) in KNOWN_UNHEALTHCHECKED_SERVICES:
            warned.append(gap)
        else:
            refused.append(gap)
    return refused, warned


# Every image a stack runs is checked, not only the one passed in. Read from Compose's own rendering.

DOCKER = "/usr/bin/docker"

# As the unit runs it, as JSON. `--no-interpolate` leaves `${IMAGE}` unsubstituted: no secret is printed.
COMPOSE_RENDER_ARGV = (
    "compose", "--profile", "*", "config", "--format", "json", "--no-interpolate",
)
# The same, with `${...}` resolved as the unit resolves it, for refuse_nextcloud_target.
COMPOSE_RESOLVED_ARGV = ("compose", "--profile", "*", "config", "--format", "json")

# Nothing inherited: no caller COMPOSE_* variable can change the file read. Rendering needs no daemon or network.
COMPOSE_RENDER_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/root", "LC_ALL": "C"}
COMPOSE_RENDER_TIMEOUT = 60.0

# Bounds on a failed render's stderr reaching the journal.
COMPOSE_REASON_LINES = 10
COMPOSE_REASON_CHARS = 300

# What every env-file value is replaced with in the placeholder render. Fixed, so it carries no secret.
COMPOSE_PLACEHOLDER = "placeholder"

# Top-level keys the rendered model may carry. Anything else (e.g. `models`) pulls artifacts we do not inspect.
MODEL_TOP_LEVEL_KEYS = frozenset({"name", "services", "networks", "volumes", "secrets", "configs"})

# A service key that gets its runnable content from somewhere other than `image:`.
MODEL_REFUSED_SERVICE_KEYS = frozenset({"build", "extends", "provider", "models"})


def render_compose(
    directory: str,
    *,
    run=subprocess.run,
    docker: str = DOCKER,
    env=None,
    interpolate=False,
    env_values: frozenset[str] = frozenset(),
    env_keys: frozenset[str] = frozenset(),
) -> dict:
    """The stack's Compose model, parsed in memory. Its output is never logged: it can hold inline values.

    `env_keys` names the stack's env-file variables. Only a failed resolved render needs them: its own
    stderr is withheld, and the placeholder render says why instead.
    """
    try:
        result = run(
            [docker, *(COMPOSE_RESOLVED_ARGV if interpolate else COMPOSE_RENDER_ARGV)],
            cwd=directory,
            env=COMPOSE_RENDER_ENV if env is None else env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
            timeout=COMPOSE_RENDER_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DeployError(
            f"could not run `docker compose config` in {directory} ({type(error).__name__}); "
            "refusing to deploy images it could not list"
        ) from None
    if result.returncode != 0:
        if interpolate:
            # The real render's stderr is withheld: it can carry env values. The placeholder render says why.
            reason = _placeholder_render_reason(
                directory, run=run, docker=docker, env=env, env_keys=env_keys, env_values=env_values
            )
        else:
            reason = compose_failure_reason(result.stderr, env_values=env_values)
        raise DeployError(
            f"`docker compose config` failed in {directory} (exit {result.returncode}); "
            f"refusing to deploy images it could not list. {reason}"
        )
    try:
        model = json.loads(result.stdout)
    except ValueError:
        model = None
    if not isinstance(model, dict):
        raise DeployError(
            f"`docker compose config` in {directory} did not print a JSON object; "
            "refusing to deploy"
        )
    return model


# A `failed to read <path>: line N:` line: what follows is file content, possibly a secret.
_FAILED_TO_READ = re.compile(r"^\s*(failed to read .+?): line (\d+):")


def _placeholder_render_reason(
    directory: str,
    *,
    run: Callable[..., subprocess.CompletedProcess[str]],
    docker: str,
    env: dict[str, str] | None,
    env_keys: frozenset[str],
    env_values: frozenset[str],
) -> str:
    """Why the resolved render failed, found by rendering again with every env-file value replaced.

    Same argv and same variables as the real render, except that each env-file key's value is
    COMPOSE_PLACEHOLDER. Its stderr goes through the same redaction as the no-interpolate render.
    """
    base = COMPOSE_RENDER_ENV if env is None else env
    placeholder_env = {key: (COMPOSE_PLACEHOLDER if key in env_keys else value) for key, value in base.items()}
    try:
        result = run(
            [docker, *COMPOSE_RESOLVED_ARGV],
            cwd=directory,
            env=placeholder_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
            timeout=COMPOSE_RENDER_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"the placeholder render could not run ({type(error).__name__})"
    if result.returncode == 0:
        return (
            "the placeholder render passed with every env-file value replaced, so the failure "
            "depends on those values"
        )
    return "the placeholder render failed too; " + compose_failure_reason(
        result.stderr, env_values=env_values
    )


def compose_failure_reason(stderr: str | None, *, env_values: frozenset[str]) -> str:
    """What a failed render says, safe for the journal. Stdout is never an input.

    Lines carrying an env-file value are replaced whole; the rest go through redact_diagnostic_line.
    """
    reasons = []
    for raw in [line for line in (stderr or "").splitlines() if line.strip()][:COMPOSE_REASON_LINES]:
        if any(value in raw for value in env_values):
            reasons.append(f"{REDACTED} (line carries a value from the stack's env file)")
            continue
        cut = _FAILED_TO_READ.match(raw)
        line = f"{cut.group(1)}: line {cut.group(2)}" if cut else raw
        reasons.append(redact_diagnostic_line(line).strip()[:COMPOSE_REASON_CHARS])
    if not reasons:
        return "compose printed no reason on stderr; run it there by hand to read why"
    return "compose said: " + " | ".join(reasons)


def _holds_image_mount(node) -> bool:
    if isinstance(node, dict):
        kind = node.get("type")
        if isinstance(kind, str) and kind.strip().lower() == "image":
            return True
        return any(_holds_image_mount(value) for value in node.values())
    if isinstance(node, list):
        return any(_holds_image_mount(value) for value in node)
    return False


def model_images(model: dict, image: str) -> tuple[bool, list[tuple[str, str]]]:
    """`(pin_seen, [(service, literal reference)])`. Raises DeployError for content no `image:` names."""
    for key in model:
        if key not in MODEL_TOP_LEVEL_KEYS and not str(key).startswith("x-"):
            raise DeployError(
                f"the Compose model has a top-level `{key}`, which this program does not "
                "know to look for images in; refusing to deploy"
            )
    services = model.get("services")
    if not isinstance(services, dict):
        raise DeployError("the Compose model has no services; refusing to deploy")
    pin_seen = False
    literals: list[tuple[str, str]] = []
    for name, service in services.items():
        if not isinstance(service, dict):
            raise DeployError(f"service {name!r} is not a mapping in the Compose model")
        refused = MODEL_REFUSED_SERVICE_KEYS & set(service)
        if refused:
            raise DeployError(
                f"service {name!r} uses `{sorted(refused)[0]}`, so what it runs is not an "
                "image this program can verify; refusing to deploy"
            )
        if _holds_image_mount(service):
            raise DeployError(
                f"service {name!r} mounts an image (`type: image`), which runs an image no "
                "`image:` line names; refusing to deploy"
            )
        reference = service.get("image")
        if not isinstance(reference, str) or not reference.strip():
            raise DeployError(f"service {name!r} names no `image:` in the Compose model")
        if IMAGE_PIN_REFERENCE.fullmatch(reference) or reference == image:
            pin_seen = True
        elif "$" in reference:
            raise DeployError(
                f"service {name!r} image {reference!r} is interpolated, and only ${{IMAGE}} "
                "is resolved here; write the digest-pinned reference"
            )
        else:
            try:
                validate_image_ref(reference)
            except DeployError as error:
                raise DeployError(f"service {name!r}: {error}") from None
            literals.append((name, reference))
    return pin_seen, literals


def verify_compose_images(
    stack: str, directory: str, image: str, *, run=subprocess.run, render=None
) -> None:
    """Hold every image the stack runs to the attestation rule. Non-pin images must be literal digests."""
    model = (render or render_compose)(directory)
    pin_seen, literals = model_images(model, image)
    if not pin_seen:
        raise DeployError(
            f"no service in {directory} takes its image from the pin, so a pin written "
            "here would not take effect"
        )
    verified = {image}
    for service, reference in literals:
        if reference in verified:
            continue
        verified.add(reference)
        try:
            attested = verify_attestation(reference, stack=stack, run=run)
        except DeployError as error:
            raise DeployError(f"service {service!r}: {error}") from None
        if not attested:
            print(
                f"branchleft-deploy: {stack}: service {service!r} runs {attested_name(reference)}, "
                "which is unattested by exemption (UNATTESTED_STACK_IMAGES)",
                file=sys.stderr,
            )


def write_image_env(path: str, image: str) -> None:
    """Replace the file atomically, with permissions set before the rename."""
    directory = os.path.dirname(path)
    handle_fd, temporary = tempfile.mkstemp(dir=directory, prefix=".branchleft-deploy-")
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            handle.write(f"IMAGE={image}\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


# Health words that count as up (no healthcheck, starting, healthy). "unhealthy" is not up.
_UP_HEALTH_WORDS = frozenset({"none", "starting", "healthy"})


def pinned_image_is_up(stack: str, image: str, *, run=subprocess.run) -> bool | None:
    """Whether every container running the just-pinned image is running and not unhealthy."""
    listing = run(
        [
            "docker",
            "ps",
            "--all",
            "--quiet",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={stack}",
            "--filter",
            f"ancestor={image}",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if listing.returncode != 0:
        return None
    ids = [line for line in listing.stdout.splitlines() if line.strip()]
    if not ids:
        return False
    states = run(
        [
            "docker",
            "inspect",
            "--type",
            "container",
            "--format",
            "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            *ids,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    # A container can vanish between the two calls: that is no evidence either way.
    if states.returncode != 0:
        return None
    lines = [line for line in states.stdout.splitlines() if line.strip()]
    if len(lines) != len(ids):
        return None
    up = True
    for line in lines:
        words = line.split()
        if len(words) != 2:
            return None
        status, health = words
        if status != "running" or health not in _UP_HEALTH_WORDS:
            up = False
    return up


DIAGNOSIS_JOURNAL_LINES = 120
DIAGNOSIS_STATUS_LINES = 30
DIAGNOSIS_CONFIG_LINES = 40
DIAGNOSIS_LINE_CHARS = 400
DIAGNOSIS_TOTAL_BYTES = 8192
DIAGNOSIS_TIMEOUT = 20
# Shorter values are not matched as text (they would blank the log); the assignment rule still catches them by key.
DIAGNOSIS_MIN_SECRET_VALUE = 8
REDACTED = "<redacted>"

_NAME_WORDS = r"(?:pass(?:word|wd|phrase)?|secret|token|api[-_]?key|key|credential|auth\w*|cookie|session)"
_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z ]*" + "PRIV" + r"ATE KEY-----.*?(?:-----END [A-Z ]*" + "PRIV" + r"ATE KEY-----|\Z)",
    re.S,
)
_KNOWN_SHAPES = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}"
    r"|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)"
)
_AUTH_HEADER = re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie)\b\s*[:=].*")
_SCHEME_CRED = re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}")
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@")
_NAMED_FIELD = re.compile(
    r"(?i)(?P<key>[\"']?[\w.-]*" + _NAME_WORDS + r"[\w.-]*[\"']?\s*[:=]\s*)"
    r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s,;}]+)"
)
_NAMED_FLAG = re.compile(r"(?i)(--?[\w-]*" + _NAME_WORDS + r"[\w-]*[ =])\S+")
_ASSIGNMENT = re.compile(
    r"(?<![\w.-])(?P<key>[A-Za-z_][\w.-]*)=(?P<value>\"[^\"]*\"|'[^']*'|\S*)"
)
# Keys whose values are exit facts, not configuration: `(code=exited, status=1/FAILURE)`.
_SAFE_ASSIGNMENT_KEYS = frozenset({"code", "status", "signal", "result"})
_SAFE_ASSIGNMENT_VALUE = re.compile(r"\A[A-Za-z0-9/_.-]{1,24}\Z")
_LONG_RUN = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{32,}")
_CONTROL = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]")


# logfmt fields of docker's own errors: the message is the diagnosis, so its inner assignments
# are redacted rather than the whole value.
_MESSAGE_KEYS = frozenset({"level", "msg", "time", "error", "err"})


def _redact_assignment(match: re.Match) -> str:
    key, value = match.group("key"), match.group("value")
    if key.lower() in _MESSAGE_KEYS:
        quote = value[0] if len(value) > 1 and value[0] in "\"'" and value[-1] == value[0] else ""
        inner = value[len(quote) : len(value) - len(quote)]
        return f"{key}={quote}{_ASSIGNMENT.sub(_redact_assignment, inner)}{quote}"
    if key.lower() in _SAFE_ASSIGNMENT_KEYS and _SAFE_ASSIGNMENT_VALUE.match(value.rstrip(",);]")):
        return match.group(0)
    return f"{key}={REDACTED}"


def _redact_long_token(match: re.Match) -> str:
    run = match.group(0)
    if match.string[max(0, match.start() - 7) : match.start()] == "sha256:":
        return run  # an image digest is public and is the thing being diagnosed
    mixed = (
        re.search(r"[0-9]", run)
        and re.search(r"[A-Za-z]", run)
        and ("/" not in run or re.search(r"[A-Z]", run) and re.search(r"[a-z]", run))
    )
    return REDACTED if mixed else run


def redact_diagnostic_line(line: str) -> str:
    """One host line made safe for a public CI log."""
    line = _CONTROL.sub("", line).rstrip()
    line = _KEY_BLOCK.sub(REDACTED, line)
    line = _AUTH_HEADER.sub(lambda m: f"{m.group(1)}: {REDACTED}", line)
    line = _SCHEME_CRED.sub(lambda m: f"{m.group(1)} {REDACTED}", line)
    line = _URL_USERINFO.sub(lambda m: f"{m.group(1)}{REDACTED}@", line)
    line = _KNOWN_SHAPES.sub(REDACTED, line)
    line = _NAMED_FIELD.sub(lambda m: m.group("key") + REDACTED, line)
    line = _NAMED_FLAG.sub(lambda m: m.group(1) + REDACTED, line)
    line = _ASSIGNMENT.sub(_redact_assignment, line)
    line = _LONG_RUN.sub(_redact_long_token, line)
    # `::name::` at the start of a runner log line is a workflow command.
    line = line.replace("::", ": :")
    if len(line) > DIAGNOSIS_LINE_CHARS:
        line = line[:DIAGNOSIS_LINE_CHARS] + " ...[truncated]"
    return line


def bound_diagnosis(
    text: str, *, max_lines: int, env_values: frozenset[str] = frozenset()
) -> list[str]:
    """The last `max_lines` redacted lines. A line carrying an env-file value is replaced whole."""
    lines = []
    for raw in text.splitlines():
        if any(value in raw for value in env_values):
            lines.append(f"{REDACTED} (line carries a value from the stack's env file)")
        else:
            lines.append(redact_diagnostic_line(raw))
    return [line for line in lines if line.strip()][-max_lines:]


def read_env_file(path: str) -> dict[str, str]:
    """KEY=VALUE pairs of a systemd EnvironmentFile; {} if absent. Unreadable raises (values must stay out of the log)."""
    pairs: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except FileNotFoundError:
        return pairs
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key.strip()):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        pairs[key.strip()] = value
    return pairs


def restart_diagnosis(
    stack: str,
    *,
    run=subprocess.run,
    config_dir: str = CONFIG_DIR,
    stack_dir: str = STACK_DIR,
) -> str:
    """The unit's status, journal and Compose validation, redacted and bounded. "" on any failure: reading never changes the deploy."""
    unit = f"branchleft-compose@{stack}"
    compose_file = compose_file_path(stack, stack_dir)
    try:
        stack_env = read_env_file(os.path.join(config_dir, f"{stack}.env"))
        pins = read_env_file(image_env_path(stack, config_dir))
    except OSError:
        return ""
    env_values = frozenset(
        value for value in stack_env.values() if len(value) >= DIAGNOSIS_MIN_SECRET_VALUE
    )
    # The unit's environment (pin, then stack secrets). Its output is never printed bare.
    unit_env = {**os.environ, **pins, **stack_env}
    sections = []
    for title, argv, limit, extra, report_status in (
        (
            "systemctl status",
            ["systemctl", "status", "--no-pager", "--full", "--lines=0", unit],
            DIAGNOSIS_STATUS_LINES,
            {},
            False,
        ),
        (
            f"journalctl, last {DIAGNOSIS_JOURNAL_LINES} lines",
            ["journalctl", "-u", unit, "-n", str(DIAGNOSIS_JOURNAL_LINES), "--no-pager", "-o", "short-iso"],
            DIAGNOSIS_JOURNAL_LINES,
            {},
            False,
        ),
        (
            "docker compose config --quiet",
            # --quiet: without it `config` prints the resolved file, env values included, into a public log.
            ["docker", "compose", "-f", compose_file, "config", "--quiet"],
            DIAGNOSIS_CONFIG_LINES,
            {"cwd": os.path.dirname(compose_file), "env": unit_env},
            True,
        ),
    ):
        try:
            result = run(
                argv,
                check=False,
                capture_output=True,
                text=True,
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=DIAGNOSIS_TIMEOUT,
                **extra,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        body = bound_diagnosis(
            f"{result.stdout or ''}\n{result.stderr or ''}",
            max_lines=limit,
            env_values=env_values,
        )
        if report_status:
            body = [f"exit status {result.returncode}", *body]
        if body:
            sections.append(f"--- {title} ---\n" + "\n".join(body))
    if not sections:
        return ""
    header = f"branchleft-deploy: {unit} failed to restart; unit diagnosis (redacted, bounded)\n"
    text = header + "\n".join(sections) + "\n--- end of diagnosis ---\n"
    encoded = text.encode("utf-8")
    if len(encoded) > DIAGNOSIS_TOTAL_BYTES:
        text = "...[earlier lines dropped]\n" + encoded[-DIAGNOSIS_TOTAL_BYTES:].decode("utf-8", "ignore")
    return text


# Nextcloud is not a deploy target. These names mirror hetzner/nextcloud1/stack/compose.yml (test-held); Docker prefixes volumes with the project, so both forms are refused.
NEXTCLOUD_PROJECTS = frozenset({"nextcloud1"})
NEXTCLOUD_VOLUMES = frozenset({"nextcloud-app", "nextcloud-db"})
NEXTCLOUD_NAMES = NEXTCLOUD_PROJECTS | NEXTCLOUD_VOLUMES | frozenset(
    f"{project}_{volume}" for project in NEXTCLOUD_PROJECTS for volume in NEXTCLOUD_VOLUMES
)
# A whole Nextcloud name, or a `container:` reference that shares its volumes or namespaces.
NEXTCLOUD_REFERENCE = re.compile(
    r"(?<![\w.-])(?:"
    + "|".join(re.escape(name) for name in sorted(NEXTCLOUD_NAMES, key=len, reverse=True))
    + r")(?![\w.-])|\bcontainer:(?:"
    + "|".join(re.escape(name) for name in sorted(NEXTCLOUD_PROJECTS))
    + r")[-_]"
)

# The only COMPOSE_* variable a stack's env file may set: others can change the files or project acted on.
ALLOWED_STACK_COMPOSE_VARIABLES = frozenset({"COMPOSE_PROFILES"})


def nextcloud_reference(node) -> str | None:
    """The first Nextcloud name in any key or string of a rendered Compose model."""
    if isinstance(node, str):
        match = NEXTCLOUD_REFERENCE.search(node)
        return match.group(0) if match else None
    if isinstance(node, dict):
        children = [*node.keys(), *node.values()]
    elif isinstance(node, list):
        children = node
    else:
        return None
    for child in children:
        found = nextcloud_reference(child)
        if found:
            return found
    return None


def refuse_nextcloud_target(
    stack: str, image: str, *, config_dir: str = CONFIG_DIR, stack_dir: str = STACK_DIR
) -> None:
    """Refuse a deploy that Compose resolves to Nextcloud's project or volumes."""
    if stack in NEXTCLOUD_PROJECTS:
        raise DeployError(
            f"stack {stack!r} is Nextcloud's compose project; "
            "Nextcloud is not a deploy target, refusing to deploy"
        )
    env_path = os.path.join(config_dir, f"{stack}.env")
    try:
        stack_env = read_env_file(env_path)
    except (OSError, UnicodeDecodeError) as error:
        raise DeployError(
            f"could not read {env_path} ({type(error).__name__}), so the project the unit "
            "would run cannot be checked against Nextcloud's; refusing to deploy"
        ) from None
    refused = sorted(
        key
        for key in stack_env
        if key.startswith("COMPOSE_") and key not in ALLOWED_STACK_COMPOSE_VARIABLES
    )
    if refused:
        raise DeployError(
            f"{env_path} sets {', '.join(refused)}, which can point the unit's "
            "`docker compose up` at another project, such as Nextcloud's; refusing to deploy"
        )
    compose_file = compose_file_path(stack, stack_dir)
    if not os.path.exists(compose_file):
        return  # deploy() refuses this itself, and nothing starts.
    # The unit's environment: the pin, then the stack's own file, which wins.
    unit_env = {**COMPOSE_RENDER_ENV, "IMAGE": image, **stack_env}
    directory = os.path.dirname(compose_file)
    # Both renders: the resolved one has the names in use; the unresolved keeps declared, unmounted volumes.
    stack_env_values = frozenset(
        value for value in stack_env.values() if len(value) >= DIAGNOSIS_MIN_SECRET_VALUE
    )
    for interpolate in (True, False):
        model = render_compose(
            directory,
            env=unit_env,
            interpolate=interpolate,
            env_values=stack_env_values,
            env_keys=frozenset(stack_env),
        )
        found = nextcloud_reference(model)
        if found:
            # Only the matched name is printed: the resolved model holds secrets.
            raise DeployError(
                f"the Compose model of {directory} names {found!r}, a Nextcloud project "
                "or volume; Nextcloud is not a deploy target, refusing to deploy"
            )


def deploy(
    stack: str,
    image: str,
    *,
    config_dir: str = CONFIG_DIR,
    stack_dir: str = STACK_DIR,
    run=subprocess.run,
    lock_timeout: float = DEPLOY_LOCK_TIMEOUT,
    lock_poll_interval: float = DEPLOY_LOCK_POLL_INTERVAL,
    render=None,
) -> None:
    validate_stack_name(stack)
    validate_image_ref(image)
    # Before any network check, so before anything starts.
    refuse_nextcloud_target(stack, image, config_dir=config_dir, stack_dir=stack_dir)
    # Before the lock, the pin write and any restart: a refusal here leaves the pin and stack untouched.
    if verify_attestation(image, stack=stack, run=run):
        require_passing_record(image, config_dir=config_dir)

    compose_file = compose_file_path(stack, stack_dir)
    if not os.path.exists(compose_file):
        raise DeployError(f"no compose file at {compose_file}")

    # A digest the Compose file never reads is a pin in name only: checked, not assumed.
    with open(compose_file, encoding="utf-8") as handle:
        compose_text = handle.read()
    if not resolves_image_from_env(compose_text):
        if has_fail_open_image_reference(compose_text):
            raise DeployError(
                f"{compose_file} reaches for IMAGE in a form that survives an empty "
                "pin (${IMAGE:-default} or $IMAGE); use ${IMAGE} or ${IMAGE:?message}, "
                "which fail closed"
            )
        raise DeployError(
            f"{compose_file} does not resolve its image from ${{IMAGE}}, "
            "so a pin written here would not take effect"
        )

    # The pin was verified above; every other image the stack runs is verified
    # here, still before the lock, the pin write and any restart.
    verify_compose_images(
        stack, os.path.dirname(compose_file), image, run=run, render=render
    )

    # `up --wait` rolls back only a service with a healthcheck. Checked before any change.
    try:
        refused, warned = health_signal_gaps(stack, compose_text)
    except ComposeParseError as error:
        # A parser limit is not a property of the stack: refusing over it would be an outage it never had.
        print(
            f"branchleft-deploy: warning: could not determine {stack}'s health "
            f"signal from {compose_file}: {error}",
            file=sys.stderr,
        )
        refused, warned = [], []

    if refused:
        raise DeployError(
            f"{compose_file} has no health signal for: {', '.join(refused)}. "
            "`docker compose up --wait` cannot report a rollback-worthy failure "
            "without a healthcheck; give the service one, or add its (stack, "
            "service) pair to KNOWN_UNHEALTHCHECKED_SERVICES as a reviewed, "
            "accepted gap"
        )
    for gap in warned:
        print(
            f"branchleft-deploy: warning: {stack}: {gap} has no health signal; "
            "a crash loop after this restart will not roll back "
            "(KNOWN_UNHEALTHCHECKED_SERVICES)",
            file=sys.stderr,
        )

    env_path = image_env_path(stack, config_dir)
    # Write, restart and rollback share one lock, so no second deploy can interleave.
    with stack_deploy_lock(
        stack, config_dir, timeout=lock_timeout, poll_interval=lock_poll_interval
    ):
        previous = read_current_image(env_path)
        write_image_env(env_path, image)

        result = run(["systemctl", "restart", f"branchleft-compose@{stack}"], check=False)
        if result.returncode == 0:
            return

        # Any failure here, including a closed stderr, must not stop the rollback.
        try:
            diagnosis = restart_diagnosis(
                stack, run=run, config_dir=config_dir, stack_dir=stack_dir
            )
            if diagnosis:
                print(diagnosis, end="", file=sys.stderr)
                sys.stderr.flush()
        except Exception:
            pass

        if previous is None:
            # Nothing to roll back to. No ExecStop, so earlier containers may still be up: do not assert it is down.
            os.unlink(env_path)
            raise DeployError(
                f"branchleft-compose@{stack} failed to start on {image}, and there "
                "was no previous pin to fall back to. This does not mean the stack "
                "has never run or is down now -- check `docker ps --filter "
                f"label=com.docker.compose.project={stack}` before running "
                "anything destructive against it"
            )

        image_status = pinned_image_is_up(stack, image, run=run)
        if image_status is None:
            raise DeployError(
                f"branchleft-compose@{stack} restart reported failure, and "
                "whether the newly pinned image itself came up could not be "
                "checked (`docker ps` or `docker inspect` failed); the pin was left in place rather "
                "than rolled back on a guess. Check `docker compose -p "
                f"{stack} ps` by hand before deciding anything"
            )
        if image_status:
            raise DeployError(
                f"branchleft-compose@{stack} restart reported failure, but a "
                f"container running the newly pinned {image} is up and not "
                "unhealthy; the failure does not implicate that image, so the "
                "pin was left in place rather than rolled back. Check `docker "
                f"compose -p {stack} ps` for which service actually failed its "
                "wait"
            )

        write_image_env(env_path, previous)
        # A rollback overwrites the pin with no history; `logger` records it in the journal.
        run(
            [
                "logger",
                "-t",
                "branchleft-deploy",
                f"{stack}: automatic rollback from {image} to {previous} -- "
                "restart failed and the pinned image's own container was not up",
            ],
            check=False,
        )

        # The rollback's own outcome decides the report: claiming recovery that did not happen hides the outage.
        rollback = run(["systemctl", "restart", f"branchleft-compose@{stack}"], check=False)
        if rollback.returncode != 0:
            # No ExecStop: `docker compose down` never fires, so whatever the last `up` started may still run.
            raise DeployError(
                f"restart of branchleft-compose@{stack} failed AND the rollback to "
                f"{previous} also failed to start; branchleft-compose@{stack} is "
                "now `failed` on both pins, which is the unit's state, not the "
                "containers' -- check `docker ps --filter "
                f"label=com.docker.compose.project={stack}` for what is actually "
                "running before assuming an outage"
            )
        raise DeployError(
            f"restart of branchleft-compose@{stack} failed; rolled back to {previous}"
        )


# Generous for a reference, small enough to refuse other input. Reads one byte extra to tell "at" from "over" the limit.
SLOT_STDIN_LIMIT = 4096

SLOT_FLAG = "--slot"


def read_slot_image(stream, *, limit: int = SLOT_STDIN_LIMIT) -> str:
    """The one caller-supplied value in slot mode, from stdin. splitlines() also breaks on control separators, so a hidden second token is refused."""
    raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise DeployError(
            f"image reference on stdin exceeds {limit} bytes; expected one "
            "digest-pinned reference"
        )
    lines = raw.splitlines()
    if not lines:
        raise DeployError("no image reference on stdin")
    if len(lines) != 1:
        raise DeployError(
            f"expected exactly one line on stdin, got {len(lines)}; a slot key "
            "deploys one image to its own stack and nothing else"
        )
    return validate_image_ref(lines[0])


LOCK_TIMEOUT_ENV_VAR = "BRANCHLEFT_DEPLOY_LOCK_TIMEOUT"


# Syslog tag of the journal line.
JOURNAL_TAG = "branchleft-deploy"


def log_refusal(stack: str, error: DeployError, *, run=subprocess.run) -> None:
    """Write a refused or failed deploy to the journal. Logging never changes the outcome; no pin or secret is logged."""
    try:
        run(
            ["logger", "-t", JOURNAL_TAG, f"{stack!r}: refused: {error}"],
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except OSError:
        pass


def main(argv: list[str], *, stdin=None, deploy=deploy, log=log_refusal) -> int:
    usage = (
        "usage: branchleft-deploy <stack> <image@sha256:...>\n"
        f"       branchleft-deploy {SLOT_FLAG} <stack>   (image read from stdin)"
    )
    if len(argv) != 3:
        print(usage, file=sys.stderr)
        return 2

    slot_mode = argv[1] == SLOT_FLAG
    stack = argv[2] if slot_mode else argv[1]
    deploy_kwargs = {}
    override = os.environ.get(LOCK_TIMEOUT_ENV_VAR)
    if override is not None:
        try:
            deploy_kwargs["lock_timeout"] = float(override)
        except ValueError:
            print(
                f"branchleft-deploy: ignoring invalid {LOCK_TIMEOUT_ENV_VAR}="
                f"{override!r} (not a number); using the default",
                file=sys.stderr,
            )
    try:
        if slot_mode:
            # Ahead of the read, which blocks until stdin closes.
            validate_stack_name(stack)
            image = read_slot_image(stdin or sys.stdin)
        else:
            image = argv[2]
        deploy(stack, image, **deploy_kwargs)
    except DeployError as error:
        print(f"branchleft-deploy: {error}", file=sys.stderr)
        log(stack, error)
        return 1
    print(f"branchleft-deploy: {stack} now pinned to {image}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
