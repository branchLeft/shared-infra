"""Carry a signed, digest-pinned container image to a host that never pulls.

Two halves, each refusing on the first failed check:

- ``release``: on a runner with a registry token, pull the image by digest, verify its
  attestation with ``branchleft-verify-image`` for the signer listed for it, tag it with its
  local name, save it, and write a sidecar with the archive's sha256.
- ``host``: on the host, refuse an archive whose sha256 is not the sidecar's, load it, and
  require that docker lists exactly one image whose RepoDigests hold the pinned digest. An image
  already on the host is not loaded. The archive is removed on every way out.

The sha256 only proves the archive arrived whole. The pin is proved by the digest docker lists
after the load, which is the same check the spool and demo1_build roles make.

Images are listed in carried_images.json; an entry with an empty digest is not listed, so the
tool does nothing for it. Usage: ``carry_image.py release|host --help``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

LIST_PATH: Final = Path(__file__).resolve().parent / "carried_images.json"
VERIFIER: Final = (
    Path(__file__).resolve().parents[1]
    / "roles"
    / "deploy_verifier"
    / "files"
    / "branchleft-verify-image.py"
)
PLATFORM: Final = "linux/amd64"
DIGEST_BARE: Final = re.compile(r"[0-9a-f]{64}")
NAME_PATTERN: Final = re.compile(r"[a-z0-9][a-z0-9._-]*")
REPOSITORY_PATTERN: Final = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/[a-z0-9][a-z0-9._/-]*")
REPO_PATTERN: Final = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")


class RefusedError(Exception):
    """A check failed. The reason is a fixed code that holds no text from any input."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Image:
    name: str
    repository: str
    digest: str  # bare 64 hex, empty when the image is not listed
    repo: str
    signer: str

    @property
    def pull_reference(self) -> str:
        return f"{self.repository}@sha256:{self.digest}"

    @property
    def host_reference(self) -> str:
        return f"{self.name}@sha256:{self.digest}"


@dataclass(frozen=True)
class Archive:
    archive: Path
    sidecar: Path


class Reply(Protocol):
    @property
    def returncode(self) -> int: ...

    @property
    def stdout(self) -> str: ...


Runner = Callable[[Sequence[str]], Reply]


def run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(argv), check=False, capture_output=True, text=True)  # noqa: S603


def load_images(path: Path) -> tuple[Image, ...]:
    """Read and check the list. Every entry is checked, listed or not.

    Raises:
        RefusedError: the list cannot be read, or an entry is not well formed.
    """
    try:
        document = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise RefusedError("image_list_unreadable") from error
    entries = document.get("images") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise RefusedError("image_list_shape")
    images: list[Image] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise RefusedError("image_entry_shape")
        images.append(_checked(entry))
    return tuple(images)


def _checked(entry: dict[str, object]) -> Image:
    def text(key: str) -> str:
        value = entry.get(key)
        if not isinstance(value, str):
            raise RefusedError("image_entry_value")
        return value

    name, repository, digest = text("name"), text("repository"), text("digest")
    repo, signer = text("repo"), text("signer")
    if not NAME_PATTERN.fullmatch(name):
        raise RefusedError("image_name")
    if not REPOSITORY_PATTERN.fullmatch(repository):
        raise RefusedError("image_repository")
    if digest and not DIGEST_BARE.fullmatch(digest):
        raise RefusedError("image_digest")
    if not REPO_PATTERN.fullmatch(repo):
        raise RefusedError("image_repo")
    prefix = f"{repo}/.github/workflows/"
    if not signer.startswith(prefix) or not signer[len(prefix) :].endswith(".yml"):
        raise RefusedError("image_signer_outside_repo")
    return Image(name=name, repository=repository, digest=digest, repo=repo, signer=signer)


def listed(images: Sequence[Image]) -> tuple[Image, ...]:
    return tuple(image for image in images if image.digest)


def _listing(stdout: str) -> list[object] | None:
    try:
        parsed = json.loads(stdout)
    except ValueError:
        return None
    return parsed if isinstance(parsed, list) else None


def _holds_pin(stdout: str, digest: str) -> bool:
    """True only when docker lists exactly one image and its RepoDigests end in the digest."""
    listing = _listing(stdout)
    if listing is None or len(listing) != 1 or not isinstance(listing[0], dict):
        return False
    repo_digests = listing[0].get("RepoDigests")
    if not isinstance(repo_digests, list):
        return False
    return any(
        isinstance(item, str) and item.endswith("@sha256:" + digest) for item in repo_digests
    )


def release_prepare(image: Image, runner: Runner, workdir: Path) -> Archive:
    """Pull by digest, verify the signer, save the tagged image, and write its sha256.

    Raises:
        RefusedError: a check failed before the archive was written.
    """
    pulled = runner(["docker", "pull", "--platform", PLATFORM, image.pull_reference])
    if pulled.returncode != 0:
        raise RefusedError("pull_failed")
    seen = runner(["docker", "image", "inspect", image.pull_reference])
    if not _holds_pin(seen.stdout, image.digest):
        raise RefusedError("pulled_digest_mismatch")
    verified = runner(
        [sys.executable, str(VERIFIER), image.pull_reference, image.repo, image.signer]
    )
    if verified.returncode != 0:
        raise RefusedError("attestation_missing")
    tagged = runner(["docker", "tag", image.pull_reference, image.name])
    if tagged.returncode != 0:
        raise RefusedError("tag_failed")
    archive = workdir / f"{image.name}.tar"
    saved = runner(["docker", "save", "-o", str(archive), image.name])
    if saved.returncode != 0 or not archive.exists():
        raise RefusedError("save_failed")
    sidecar = workdir / f"{image.name}.json"
    sidecar.write_text(
        json.dumps(
            {
                "name": image.name,
                "digest": image.digest,
                "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            }
        )
    )
    return Archive(archive=archive, sidecar=sidecar)


def host_apply(image: Image, archive: Path, sidecar: Path, runner: Runner) -> str:
    """Load the archive unless the pinned digest is already there.

    Returns:
        "present" when nothing was loaded, "loaded" otherwise.

    Raises:
        RefusedError: a check failed. The archive is removed on every way out.
    """
    try:
        if _holds_pin(
            runner(["docker", "image", "inspect", image.host_reference]).stdout, image.digest
        ):
            return "present"
        expected = _sidecar_sha(sidecar, image)
        if not archive.is_file() or hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
            raise RefusedError("archive_sha256_mismatch")
        if runner(["docker", "load", "-i", str(archive)]).returncode != 0:
            raise RefusedError("load_failed")
        if not _holds_pin(
            runner(["docker", "image", "inspect", image.host_reference]).stdout, image.digest
        ):
            raise RefusedError("loaded_digest_mismatch")
        created = runner(["docker", "create", "--pull", "never", image.host_reference])
        if created.returncode != 0:
            raise RefusedError("create_probe_failed")
        container = created.stdout.strip()
        runner(["docker", "rm", container])
        return "loaded"
    finally:
        archive.unlink(missing_ok=True)


def _sidecar_sha(sidecar: Path, image: Image) -> str:
    try:
        record = json.loads(sidecar.read_text())
    except (OSError, ValueError) as error:
        raise RefusedError("sidecar_unreadable") from error
    if (
        not isinstance(record, dict)
        or record.get("name") != image.name
        or record.get("digest") != image.digest
    ):
        raise RefusedError("sidecar_other_image")
    sha = record.get("sha256")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise RefusedError("sidecar_no_sha256")
    return sha


def _pick(images: Sequence[Image], name: str) -> Image:
    for image in listed(images):
        if image.name == name:
            return image
    raise RefusedError("not_listed")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="mode", required=True)
    rel = sub.add_parser("release")
    rel.add_argument("name")
    rel.add_argument("workdir", type=Path)
    host = sub.add_parser("host")
    host.add_argument("name")
    host.add_argument("archive", type=Path)
    host.add_argument("sidecar", type=Path)
    args = parser.parse_args(argv)
    try:
        image = _pick(load_images(LIST_PATH), args.name)
        if args.mode == "release":
            record = release_prepare(image, run, args.workdir)
            print(f"{image.name}: archived to {record.archive.name}")
        else:
            print(f"{image.name}: {host_apply(image, args.archive, args.sidecar, run)}")
    except RefusedError as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
