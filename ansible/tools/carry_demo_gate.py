#!/usr/bin/python3 -I
"""Carry one verified demo-gate image into the demo1_gate role: digest, source commit, hashes.

Run by hand or by a workflow, never on a host. The tool runs no command and talks to no service:
its inputs are the digest the image was pushed under, the output of `gh attestation verify
--format json` for that digest, and a checkout of the source commit. It refuses unless the
attestation verifies with the demo-gate image workflow on main, its one subject is that digest,
and the three pinned files can be read from the checkout. It prints a verdict and a reason code
only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Final, NoReturn

ROLE_DEFAULT: Final = Path(__file__).resolve().parents[1] / "roles" / "demo1_gate"
REPO_URI: Final = "https://github.com/branchLeft/ghost-platform"
SIGNER_URI: Final = f"{REPO_URI}/.github/workflows/demo-gate-image.yml@refs/heads/main"
SOURCE_REF: Final = "refs/heads/main"
DIGEST_ARGUMENT: Final = re.compile(r"sha256:([0-9a-f]{64})\Z")
COMMIT_PATTERN: Final = re.compile(r"[0-9a-f]{40}\Z")
DEFAULT_LINE: Final = re.compile(r"demo1_gate_image_digest: '(?:sha256:[0-9a-f]{64})?'\Z")
SOURCE_LINE: Final = re.compile(r"demo1_gate_source_sha: [0-9a-f]{40}\Z")
SHA_LINE: Final = re.compile(r"    sha256: [0-9a-f]{64}\Z")
DEFAULT_KEY: Final = "demo1_gate_image_digest:"
SOURCE_KEY: Final = "demo1_gate_source_sha:"
DEFAULTS_RELATIVE: Final = Path("defaults") / "main.yml"
VARS_RELATIVE: Final = Path("vars") / "main.yml"
# The three files the role pins, by their path in the ghost-platform checkout. Each path is the
# key of one hash line in vars/main.yml; the tool writes the hashes it reads from the checkout.
PINNED_FILES: Final = (
    "demo-host/provision/demo_gate.py",
    "demo-host/provision/branchleft-demo-gate.service",
    "demo-host/provision/branchleft-demo-gate.tmpfiles",
)
MAX_JSON: Final = 4 << 20


class RefusedError(Exception):
    """A refusal with a reason code that holds no text from any input."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class UsageError(Exception):
    """The command line was not understood; holds no text from it."""


class Parser(argparse.ArgumentParser):
    """An argument parser that never prints an argument it was given."""

    def error(self, message: str) -> NoReturn:
        """Refuse without showing the message, which may quote a mistyped value.

        Raises:
            UsageError: always.
        """
        raise UsageError


def as_object(value: object) -> dict[str, object]:
    """Return the value itself as a JSON object, or refuse the attestation as not verified.

    The same object, not a copy, so a test's change reaches the result it was read from.

    Raises:
        RefusedError: if the value is not a JSON object.
    """
    if not isinstance(value, dict):
        raise RefusedError("attestation_not_verified")
    return value


def field(source: dict[str, object], key: str) -> object:
    """Return one field of a JSON object, or refuse the attestation as not verified.

    Raises:
        RefusedError: if the field is missing or null.
    """
    value = source.get(key)
    if value is None:
        raise RefusedError("attestation_not_verified")
    return value


def check_attestation(raw: bytes, digest_hex: str) -> str:
    """Return the source commit the attestation names, once it verifies for this digest.

    Raises:
        RefusedError: with the reason of the first check that fails.
    """
    try:
        results: object = json.loads(raw)
    except ValueError as error:
        raise RefusedError("attestation_not_verified") from error
    if not isinstance(results, list) or len(results) != 1:
        raise RefusedError("attestation_not_verified")
    verification = as_object(field(as_object(results[0]), "verificationResult"))
    statement = as_object(field(verification, "statement"))
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise RefusedError("subject_count")
    subject = as_object(subjects[0])
    if field(as_object(field(subject, "digest")), "sha256") != digest_hex:
        raise RefusedError("subject_digest_differs")
    certificate = as_object(field(as_object(field(verification, "signature")), "certificate"))
    if field(certificate, "buildSignerURI") != SIGNER_URI:
        raise RefusedError("signer_differs")
    if field(certificate, "sourceRepositoryURI") != REPO_URI:
        raise RefusedError("source_repo_differs")
    if field(certificate, "sourceRepositoryRef") != SOURCE_REF:
        raise RefusedError("source_ref_differs")
    if field(certificate, "runnerEnvironment") != "github-hosted":
        raise RefusedError("runner_differs")
    commit = certificate.get("sourceRepositoryDigest")
    if not isinstance(commit, str) or COMMIT_PATTERN.match(commit) is None:
        raise RefusedError("source_commit_unestablished")
    return commit


def read_plain(path: Path, missing: str, linked: str) -> bytes:
    """Return a regular file's bytes, refusing a link, a missing file or an unreadable one.

    Raises:
        RefusedError: with `linked` for a symbolic link, `missing` for anything else not readable.
    """
    if path.is_symlink():
        raise RefusedError(linked)
    if not path.is_file():
        raise RefusedError(missing)
    try:
        return path.read_bytes()
    except OSError as error:
        raise RefusedError(missing) from error


def read_text(path: Path, missing: str, linked: str) -> str:
    """Return a regular file's text, refusing a link, a missing file or text that is not UTF-8.

    Raises:
        RefusedError: as `read_plain`, or with `missing` when the file is not UTF-8 text.
    """
    try:
        return read_plain(path, missing, linked).decode("utf-8")
    except UnicodeDecodeError as error:
        raise RefusedError(missing) from error


def set_digest(text: str, digest_hex: str) -> str:
    """Return the role defaults with the gate's image digest set.

    Raises:
        RefusedError: unless exactly one line is the digest line in the shape the role reads.
    """
    lines = text.split("\n")
    heads = [index for index, line in enumerate(lines) if line.startswith(DEFAULT_KEY)]
    if len(heads) != 1 or DEFAULT_LINE.match(lines[heads[0]]) is None:
        raise RefusedError("defaults_shape")
    lines[heads[0]] = f"{DEFAULT_KEY} 'sha256:{digest_hex}'"
    return "\n".join(lines)


def set_pins(text: str, commit: str, pins: dict[str, str]) -> str:
    """Return the role vars with the source commit and the three file hashes set.

    Raises:
        RefusedError: unless the source line and each pinned path's hash line are in the shape
        the role reads, each exactly once.
    """
    lines = text.split("\n")
    heads = [index for index, line in enumerate(lines) if line.startswith(SOURCE_KEY)]
    if len(heads) != 1 or SOURCE_LINE.match(lines[heads[0]]) is None:
        raise RefusedError("vars_shape")
    lines[heads[0]] = f"{SOURCE_KEY} {commit}"
    for path, digest in pins.items():
        marks = [index for index, line in enumerate(lines) if line == f"  - path: {path}"]
        if len(marks) != 1 or marks[0] + 1 >= len(lines):
            raise RefusedError("vars_shape")
        if SHA_LINE.match(lines[marks[0] + 1]) is None:
            raise RefusedError("vars_shape")
        lines[marks[0] + 1] = f"    sha256: {digest}"
    return "\n".join(lines)


def replace_file(path: Path, text: str) -> None:
    """Replace a file with new text through a temporary file in its own directory, then rename."""
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".carry-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(text)
        Path(name).chmod(path.stat().st_mode & 0o777)
        Path(name).replace(path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def sha256_hex(content: bytes) -> str:
    """Return the sha256 hex digest of some bytes."""
    return hashlib.sha256(content).hexdigest()


def carry(role: Path, digest: str, verified: Path, source_root: Path, *, write: bool) -> list[str]:
    """Check the attestation and the sources, then, when asked, write the two pin files.

    Every check runs before anything is written. Returns the lines to print.

    Raises:
        RefusedError: any check fails.
    """
    digest_match = DIGEST_ARGUMENT.match(digest)
    if digest_match is None:
        raise RefusedError("digest_malformed")
    digest_hex = digest_match.group(1)
    raw = read_plain(verified, "attestation_not_verified", "attestation_not_verified")
    if len(raw) > MAX_JSON:
        raise RefusedError("attestation_not_verified")
    commit = check_attestation(raw, digest_hex)
    pins = {
        name: sha256_hex(
            read_plain(source_root / name, "source_file_missing", "source_file_symlink")
        )
        for name in PINNED_FILES
    }
    defaults_path = role / DEFAULTS_RELATIVE
    vars_path = role / VARS_RELATIVE
    defaults_text = read_text(defaults_path, "pin_file_missing", "pin_file_symlink")
    vars_text = read_text(vars_path, "pin_file_missing", "pin_file_symlink")
    new_defaults = set_digest(defaults_text, digest_hex)
    new_vars = set_pins(vars_text, commit, pins)
    if new_defaults == defaults_text and new_vars == vars_text:
        return ["carry=UNCHANGED (the pins already name this image; nothing written)"]
    if not write:
        return [
            f"carry=CHECKED digest=sha256:{digest_hex} commit={commit}"
            " (nothing written; add --write)"
        ]
    try:
        replace_file(vars_path, new_vars)
    except OSError as error:
        raise RefusedError("write_failed") from error
    try:
        replace_file(defaults_path, new_defaults)
    except OSError as error:
        replace_file(vars_path, vars_text)
        raise RefusedError("write_failed") from error
    return [f"carry=WRITTEN digest=sha256:{digest_hex} commit={commit}"]


def main(argv: Sequence[str] | None = None) -> int:
    """Run the tool; return its exit status: 0 done or unchanged, 1 refused, 2 usage."""
    parser = Parser(allow_abbrev=False, description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "--digest",
        required=True,
        help="the pushed image digest, sha256:HEX; the attestation must name exactly this",
    )
    parser.add_argument(
        "--verified",
        required=True,
        type=Path,
        help="the output of `gh attestation verify --format json` for that digest",
    )
    parser.add_argument(
        "--source-root",
        required=True,
        type=Path,
        help="a checkout of the source commit the attestation names",
    )
    parser.add_argument(
        "--role-dir", type=Path, default=ROLE_DEFAULT, help="the role to carry into"
    )
    parser.add_argument(
        "--write", action="store_true", help="write the two pin files; without it, check only"
    )
    try:
        args = parser.parse_args(argv)
    except UsageError:
        print("carry=REFUSED reason=usage_error")
        return 2
    try:
        lines = carry(
            args.role_dir,
            args.digest,
            args.verified,
            args.source_root,
            write=args.write,
        )
    except RefusedError as refusal:
        print(f"carry=REFUSED reason={refusal.reason}")
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
