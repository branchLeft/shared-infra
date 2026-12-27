"""Settle an image that the broker's /image route loaded on demo1.

The broker saves and loads an image by its content digest, so the loaded image has no name.
`settle` gives it the listed name and then proves the pin, in the same way the spool and gate
roles do:

- If `name@sha256:<digest>` already lists exactly one image whose RepoDigests end in the digest,
  nothing is done and the answer is "present".
- Otherwise exactly one image must have that digest as its id, which is what a digest-named load
  leaves. It is given the listed name, and `name@sha256:<digest>` must then list exactly one image
  whose RepoDigests end in the digest. A create probe (`docker create --pull never`) then
  confirms the layers unpack, because a tar with one changed layer loads with exit 0.

The archive is not this tool's: the broker's route deletes its own staged tar after the load.
Nothing here pulls, and nothing here reads a registry. The list is carried_images.json; an image
with an empty digest is not listed, so `settle` refuses it and does nothing else.

Usage: carry_image.py settle NAME
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

# The list sits beside the tool's directory on the host (settle/ and images/ under one
# directory), and under ansible/images in the repository (this file is in
# ansible/roles/demo1_image_settle/files/).
_LIST_CANDIDATES: Final = (
    Path(__file__).resolve().parents[1] / "images" / "carried_images.json",
    Path(__file__).resolve().parents[3] / "images" / "carried_images.json",
)
LIST_PATH: Final = next((p for p in _LIST_CANDIDATES if p.exists()), _LIST_CANDIDATES[-1])
NAME_PATTERN: Final = re.compile(r"[a-z0-9][a-z0-9._-]*")
DIGEST_PATTERN: Final = re.compile(r"sha256:[0-9a-f]{64}")
REPOSITORY_PATTERN: Final = re.compile(r"ghcr\.io/branchleft/[a-z0-9][a-z0-9._-]*")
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
    digest: str  # "sha256:<64 hex>", or empty when the image is not listed
    repo: str
    signer: str

    @property
    def host_reference(self) -> str:
        return f"{self.name}@{self.digest}"

    @property
    def local_name(self) -> str:
        """The repository path without its registry: the name the slots and the edge look up."""
        return self.repository.removeprefix("ghcr.io/")

    @property
    def local_tag(self) -> str:
        """One tag per digest, as the slot wrapper names its images: a later load cannot take it."""
        return f"{self.local_name}:sha256-{self.digest.removeprefix('sha256:')}"

    @property
    def local_reference(self) -> str:
        return f"{self.local_name}@{self.digest}"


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
    return tuple(_checked(entry) for entry in entries)


def _checked(entry: object) -> Image:
    if not isinstance(entry, dict):
        raise RefusedError("image_entry_shape")
    values: dict[str, str] = {}
    for key in ("name", "repository", "digest", "repo", "signer"):
        value = entry.get(key)
        if not isinstance(value, str):
            raise RefusedError("image_entry_value")
        values[key] = value
    name, repository, digest = values["name"], values["repository"], values["digest"]
    repo, signer = values["repo"], values["signer"]
    if not NAME_PATTERN.fullmatch(name):
        raise RefusedError("image_name")
    if not REPOSITORY_PATTERN.fullmatch(repository) or repository != f"ghcr.io/branchleft/{name}":
        raise RefusedError("image_repository")
    if digest and not DIGEST_PATTERN.fullmatch(digest):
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
    return any(isinstance(item, str) and item.endswith("@" + digest) for item in repo_digests)


def _holds_id(stdout: str, digest: str) -> bool:
    """True only when docker lists exactly one image and its id is the digest."""
    listing = _listing(stdout)
    if listing is None or len(listing) != 1 or not isinstance(listing[0], dict):
        return False
    return listing[0].get("Id") == digest


def settle(image: Image, runner: Runner) -> str:
    """Name the loaded image and prove the pin. Returns "present" or "named".

    Raises:
        RefusedError: a check failed; nothing is left named that the checks did not pass.
    """
    if not image.digest:
        raise RefusedError("not_listed")
    references = (image.host_reference, image.local_reference)
    if all(
        _holds_pin(runner(["docker", "image", "inspect", ref]).stdout, image.digest)
        for ref in references
    ):
        return "present"
    if not _holds_id(runner(["docker", "image", "inspect", image.digest]).stdout, image.digest):
        raise RefusedError("not_loaded")
    # Both names are given before either is checked: the listed name (the host's label) and
    # the registry path without its host, under this digest's own tag, which is what the slot
    # wrapper and the edge run.
    for name in (image.name, image.local_tag):
        if runner(["docker", "tag", image.digest, name]).returncode != 0:
            raise RefusedError("tag_failed")
    for ref in references:
        if not _holds_pin(runner(["docker", "image", "inspect", ref]).stdout, image.digest):
            raise RefusedError("loaded_digest_mismatch")
        created = runner(["docker", "create", "--pull", "never", ref])
        if created.returncode != 0:
            raise RefusedError("create_probe_failed")
        runner(["docker", "rm", created.stdout.strip()])
    return "named"


WAITING: Final = frozenset(("not_loaded",))
PASSED: Final = frozenset(("named", "present"))


def settle_all(images: Sequence[Image], runner: Runner) -> list[tuple[str, str]]:
    """Settle every listed image.

    Returns (name, outcome) with the outcome a result or a refusal reason.

    A load that has not happened yet is reported as "not_loaded": the timer runs this again.
    """
    results: list[tuple[str, str]] = []
    for image in images:
        try:
            results.append((image.name, settle(image, runner)))
        except RefusedError as error:
            results.append((image.name, error.reason))
    return results


def exit_code(results: Sequence[tuple[str, str]]) -> int:
    """Zero unless a check refused: a missing load is a wait, not a failure."""
    return 0 if all(outcome in PASSED | WAITING for _, outcome in results) else 1


def listed_named(name: str) -> Image:
    """The one listed image with this name.

    Raises:
        RefusedError: the name is not listed, or the list is not well formed.
    """
    matches = [image for image in listed(load_images(LIST_PATH)) if image.name == name]
    if len(matches) != 1:
        raise RefusedError("not_listed")
    return matches[0]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="mode", required=True)
    settle_parser = sub.add_parser("settle")
    settle_parser.add_argument("name")
    sub.add_parser("settle-all")
    args = parser.parse_args(argv)
    try:
        if args.mode == "settle-all":
            results = settle_all(listed(load_images(LIST_PATH)), run)
            for name, outcome in results:
                print(f"{name}: {outcome}")
            return exit_code(results)
        print(f"{args.name}: {settle(listed_named(args.name), run)}")
    except RefusedError as error:
        print(f"refused: {error.reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
