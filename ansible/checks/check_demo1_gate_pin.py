"""Check demo1_gate's pins agree with an attested demo gate image.

The pins are the image digest (owner_vars/demo1.yml; absent or empty means the gate is off), the
ghost-platform source sha and the sha256 of each of the three copied files (roles/demo1_gate
vars/main.yml). When the gate is on, each pin must agree with the attestation: a YAML file with
``image_digest``, ``source_sha`` and ``files`` (path to sha256). The copies on disk must also hash
to their pins. A digest set with no attestation to compare is refused.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml  # type: ignore[import-untyped]

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
OWNER_VARS = REPO_ROOT / "ansible" / "owner_vars" / "demo1.yml"
ROLE_VARS = REPO_ROOT / "ansible" / "roles" / "demo1_gate" / "vars" / "main.yml"
COPIES = REPO_ROOT / "ansible" / "roles" / "demo1_gate" / "files" / "ghost-platform"
DIGEST_KEY = "demo1_gate_image_digest"
SOURCE_KEY = "demo1_gate_source_sha"
FILES_KEY = "demo1_gate_files"
DIGEST_PREFIX = "sha256:"


class PinCheckError(Exception):
    """A file the check must read is missing or malformed, so it cannot say the pins agree."""


class FileUnreadableError(PinCheckError):
    """A file the check must read cannot be read."""

    def __init__(self, name: str, reason: str) -> None:
        super().__init__(f"{name} cannot be read: {reason}")


class FileNotMappingError(PinCheckError):
    """A YAML file the check must read is not a mapping at its top level."""

    def __init__(self, name: str) -> None:
        super().__init__(f"{name} is not a mapping")


class FilesNotListError(PinCheckError):
    """The role's file pins are not a list."""

    def __init__(self) -> None:
        super().__init__(f"{FILES_KEY} is not a list")


class FileEntryNoPathError(PinCheckError):
    """A file pin entry names no path."""

    def __init__(self) -> None:
        super().__init__(f"{FILES_KEY} entry has no path")


class FileEntryNoSha256Error(PinCheckError):
    """A file pin entry names a path but no sha256."""

    def __init__(self, path: str) -> None:
        super().__init__(f"{FILES_KEY} entry {path} has no sha256")


class SourceShaNotTextError(PinCheckError):
    """The role's source sha is not text."""

    def __init__(self) -> None:
        super().__init__(f"{SOURCE_KEY} is not text")


class DigestNotTextError(PinCheckError):
    """The owner's image digest is not text."""

    def __init__(self) -> None:
        super().__init__(f"{DIGEST_KEY} is not text")


class AttestationIncompleteError(PinCheckError):
    """The attestation lacks image_digest, source_sha or files, or one has the wrong type."""

    def __init__(self) -> None:
        super().__init__("attestation must name image_digest, source_sha and files")


class AttestationFilesNotTextError(PinCheckError):
    """The attestation's files map holds a key or value that is not text."""

    def __init__(self) -> None:
        super().__init__("attestation files must map path to sha256 text")


@dataclass(frozen=True)
class Pins:
    source_sha: str
    files: dict[str, str]


@dataclass(frozen=True)
class Attestation:
    image_digest: str
    source_sha: str
    files: dict[str, str]


def load_mapping(path: Path) -> dict[str, object]:
    """Return the top-level mapping of a YAML file, or refuse.

    Raises:
        FileUnreadableError: the file is missing or not YAML.
        FileNotMappingError: the file is not a mapping at its top level.
    """
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise FileUnreadableError(path.name, type(error).__name__) from error
    if not isinstance(loaded, dict):
        raise FileNotMappingError(path.name)
    return loaded


def pin_files(raw: object) -> dict[str, str]:
    """Return path to sha256 from a list of ``{path, sha256}`` entries, or refuse.

    Raises:
        FilesNotListError: the pins are not a list.
        FileEntryNoPathError: an entry names no path.
        FileEntryNoSha256Error: an entry names no sha256.
    """
    if not isinstance(raw, list):
        raise FilesNotListError()
    files: dict[str, str] = {}
    for entry in raw:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise FileEntryNoPathError()
        digest = entry.get("sha256")
        if not isinstance(digest, str):
            raise FileEntryNoSha256Error(entry["path"])
        files[entry["path"]] = digest
    return files


def read_pins(role_vars: Path = ROLE_VARS) -> Pins:
    """Return the source sha and the file pins the role holds.

    Raises:
        SourceShaNotTextError: the role's source sha is not text.
        PinCheckError: the role's vars cannot be read or hold no usable pins.
    """
    doc = load_mapping(role_vars)
    source = doc.get(SOURCE_KEY)
    if not isinstance(source, str):
        raise SourceShaNotTextError()
    return Pins(source_sha=source, files=pin_files(doc.get(FILES_KEY)))


def read_owner_digest(owner_vars: Path = OWNER_VARS) -> str:
    """Return the owner's digest value, or the empty string when the key is absent.

    Raises:
        DigestNotTextError: the owner's digest value is not text.
        PinCheckError: the owner file cannot be read.
    """
    doc = load_mapping(owner_vars)
    value = doc.get(DIGEST_KEY, "")
    if not isinstance(value, str):
        raise DigestNotTextError()
    return value


def read_attestation(path: Path) -> Attestation:
    """Return the attestation the fixture or the attester wrote.

    Raises:
        AttestationIncompleteError: a field is missing or has the wrong type.
        AttestationFilesNotTextError: the files map holds a key or value that is not text.
    """
    doc = load_mapping(path)
    digest = doc.get("image_digest")
    source = doc.get("source_sha")
    files = doc.get("files")
    if not isinstance(digest, str) or not isinstance(source, str) or not isinstance(files, dict):
        raise AttestationIncompleteError()
    if not all(isinstance(key, str) and isinstance(value, str) for key, value in files.items()):
        raise AttestationFilesNotTextError()
    return Attestation(image_digest=digest, source_sha=source, files=dict(files))


def sha256_of(path: Path) -> str:
    """Return the sha256 hex of a file's bytes.

    Raises:
        FileUnreadableError: the file cannot be read.
    """
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as error:
        raise FileUnreadableError(path.name, type(error).__name__) from error


def disagreements(
    owner_digest: str,
    pins: Pins,
    copies_root: Path,
    attestation: Attestation | None,
) -> list[str]:
    """Return every way the pins disagree with the attestation. Empty means they agree.

    An empty owner digest is off: nothing is compared. A set digest needs an attestation.
    """
    if owner_digest == "":
        return []
    if not owner_digest.startswith(DIGEST_PREFIX):
        return [f"{DIGEST_KEY} is not a sha256 digest"]
    if attestation is None:
        return [f"{DIGEST_KEY} is set but there is no attestation to compare it with"]
    problems: list[str] = []
    if owner_digest != attestation.image_digest:
        problems.append("image digest in owner_vars disagrees with the attestation")
    if pins.source_sha != attestation.source_sha:
        problems.append(f"{SOURCE_KEY} disagrees with the attestation's source_sha")
    for path, pinned in sorted(pins.files.items()):
        attested = attestation.files.get(path)
        if attested is None:
            problems.append(f"{path} has no attested sha256")
        elif pinned != attested:
            problems.append(f"{path} pin disagrees with the attestation")
        copy = copies_root / path
        if sha256_of(copy) != pinned:
            problems.append(f"{path} copy does not hash to its pin")
    for path in sorted(attestation.files.keys() - pins.files.keys()):
        problems.append(f"{path} is attested but has no pin")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    """Run the check. Exit 0 when the pins agree, 1 when they do not, 2 when unreadable."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attestation", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        owner_digest = read_owner_digest()
        pins = read_pins()
        attestation = read_attestation(args.attestation) if args.attestation else None
        problems = disagreements(owner_digest, pins, COPIES, attestation)
    except PinCheckError as error:
        print(f"demo1_gate pin check cannot run: {error}", file=sys.stderr)
        return 2
    for problem in problems:
        print(f"FAIL {problem}")
    if problems:
        return 1
    print("PASS demo1_gate pins agree with the attestation (or the gate is off)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
