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
        PinCheckError: the file is missing, not YAML, or not a mapping.
    """
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise PinCheckError(f"{path.name} cannot be read: {type(error).__name__}") from error
    if not isinstance(loaded, dict):
        raise PinCheckError(f"{path.name} is not a mapping")
    return loaded


def pin_files(raw: object) -> dict[str, str]:
    """Return path to sha256 from a list of ``{path, sha256}`` entries, or refuse."""
    if not isinstance(raw, list):
        raise PinCheckError(f"{FILES_KEY} is not a list")
    files: dict[str, str] = {}
    for entry in raw:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise PinCheckError(f"{FILES_KEY} entry has no path")
        digest = entry.get("sha256")
        if not isinstance(digest, str):
            raise PinCheckError(f"{FILES_KEY} entry {entry['path']} has no sha256")
        files[entry["path"]] = digest
    return files


def read_pins(role_vars: Path = ROLE_VARS) -> Pins:
    """Return the source sha and the file pins the role holds.

    Raises:
        PinCheckError: the role's vars cannot be read or hold no usable pins.
    """
    doc = load_mapping(role_vars)
    source = doc.get(SOURCE_KEY)
    if not isinstance(source, str):
        raise PinCheckError(f"{SOURCE_KEY} is not text")
    return Pins(source_sha=source, files=pin_files(doc.get(FILES_KEY)))


def read_owner_digest(owner_vars: Path = OWNER_VARS) -> str:
    """Return the owner's digest value, or the empty string when the key is absent.

    Raises:
        PinCheckError: the owner file cannot be read or the value is not text.
    """
    doc = load_mapping(owner_vars)
    value = doc.get(DIGEST_KEY, "")
    if not isinstance(value, str):
        raise PinCheckError(f"{DIGEST_KEY} is not text")
    return value


def read_attestation(path: Path) -> Attestation:
    """Return the attestation the fixture or the attester wrote.

    Raises:
        PinCheckError: the attestation is missing a field or holds a wrong type.
    """
    doc = load_mapping(path)
    digest = doc.get("image_digest")
    source = doc.get("source_sha")
    files = doc.get("files")
    if not isinstance(digest, str) or not isinstance(source, str) or not isinstance(files, dict):
        raise PinCheckError("attestation must name image_digest, source_sha and files")
    if not all(isinstance(key, str) and isinstance(value, str) for key, value in files.items()):
        raise PinCheckError("attestation files must map path to sha256 text")
    return Attestation(image_digest=digest, source_sha=source, files=dict(files))


def sha256_of(path: Path) -> str:
    """Return the sha256 hex of a file's bytes.

    Raises:
        PinCheckError: the file cannot be read.
    """
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as error:
        raise PinCheckError(f"{path.name} cannot be read") from error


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
