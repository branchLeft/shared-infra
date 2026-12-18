#!/usr/bin/python3 -I
"""Check a broker release's attestation before it is carried: the bytes, the signer and the tag.

Run by .github/workflows/broker-carry.yml after `gh attestation verify` has passed. It reads the
verified result that `gh attestation verify --format json` wrote and refuses unless that result
names this release's tarball, the sha256 of the file on disk, the release workflow of
branchLeft/ghost-platform and its tag. Prints a verdict and a reason code only; see
ansible/tools/README.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final, NoReturn

REPO_URI: Final = "https://github.com/branchLeft/ghost-platform"
SIGNER_PATH: Final = "/.github/workflows/broker-release.yml"
VERSION_PATTERN: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
DIGEST_PATTERN: Final = re.compile(r"[0-9a-f]{64}\Z")
COMMIT_PATTERN: Final = re.compile(r"[0-9a-f]{40}\Z")
MAX_TARBALL: Final = 32 << 20
MAX_JSON: Final = 4 << 20


class RefusedError(Exception):
    """A refusal with a reason code that holds no text from any input."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Parser(argparse.ArgumentParser):
    """An argument parser that never prints an argument it was given."""

    def error(self, message: str) -> NoReturn:
        """Refuse with a usage reason, without showing the message, which may quote a value.

        Raises:
            SystemExit: always, with status 2.
        """
        print("attestation=REFUSED reason=usage_error")
        raise SystemExit(2)


def as_dict(value: object) -> dict[str, object]:
    """Return the value as a JSON object, or refuse the result as malformed.

    Raises:
        RefusedError: if the value is not a JSON object.
    """
    if not isinstance(value, dict):
        raise RefusedError("result_malformed")
    return {str(key): item for key, item in value.items()}


def field(source: dict[str, object], *path: str) -> object:
    """Return the value at a path of object keys, or refuse the result as malformed.

    Raises:
        RefusedError: if a key on the path is missing or null.
    """
    current: object = source
    for key in path:
        current = as_dict(current).get(key)
        if current is None:
            raise RefusedError("result_malformed")
    return current


def read_plain_file(path: Path, limit: int, reason: str) -> bytes:
    """Return a regular file's bytes, refusing a link, a non-file or one over the limit.

    Raises:
        RefusedError: with the given reason when the file cannot be read as a plain file.
    """
    try:
        if path.is_symlink() or not path.is_file():
            raise RefusedError(reason)
        if path.stat().st_size > limit:
            raise RefusedError(reason)
        return path.read_bytes()
    except OSError as error:
        raise RefusedError(reason) from error


def check(version: str, tarball: Path, tarball_sha256: str, verified: Path) -> str:
    """Return the attested digest when every check passes.

    Raises:
        RefusedError: with the reason code of the first check that fails.
    """
    if VERSION_PATTERN.match(version) is None:
        raise RefusedError("version_not_major_minor_patch")
    if DIGEST_PATTERN.match(tarball_sha256) is None:
        raise RefusedError("digest_not_64_lower_hex")

    tarball_bytes = read_plain_file(tarball, MAX_TARBALL, "tarball_not_a_plain_file")
    if hashlib.sha256(tarball_bytes).hexdigest() != tarball_sha256:
        raise RefusedError("tarball_digest_differs")

    raw = read_plain_file(verified, MAX_JSON, "verified_unreadable")
    try:
        results: object = json.loads(raw)
    except ValueError as error:
        raise RefusedError("verified_not_json") from error
    if not isinstance(results, list) or len(results) != 1:
        raise RefusedError("verified_result_count")

    result = as_dict(results[0])
    verification = as_dict(field(result, "verificationResult"))

    subjects = verification.get("statement")
    subject_list = as_dict(subjects).get("subject") if subjects is not None else None
    if not isinstance(subject_list, list) or len(subject_list) != 1:
        raise RefusedError("subject_count")
    subject = as_dict(subject_list[0])
    if subject.get("name") != f"broker-bundle-{version}.tar.gz":
        raise RefusedError("subject_name_differs")
    if field(subject, "digest", "sha256") != tarball_sha256:
        raise RefusedError("subject_digest_differs")

    certificate = as_dict(field(verification, "signature", "certificate"))
    tag = f"broker-v{version}"
    if field(certificate, "buildSignerURI") != f"{REPO_URI}{SIGNER_PATH}@refs/tags/{tag}":
        raise RefusedError("signer_differs")
    if field(certificate, "sourceRepositoryURI") != REPO_URI:
        raise RefusedError("source_repo_differs")
    if field(certificate, "sourceRepositoryRef") != f"refs/tags/{tag}":
        raise RefusedError("source_ref_differs")
    commit = field(certificate, "sourceRepositoryDigest")
    if not isinstance(commit, str) or COMMIT_PATTERN.match(commit) is None:
        raise RefusedError("source_digest_malformed")
    if field(certificate, "buildTrigger") != "push":
        raise RefusedError("trigger_differs")
    if field(certificate, "runnerEnvironment") != "github-hosted":
        raise RefusedError("runner_differs")
    return tarball_sha256


def main(argv: Sequence[str] | None = None) -> int:
    """Run the check and print one verdict line. Returns 0 on a pass, 1 on a refusal."""
    parser = Parser(description="Check a broker release attestation before the carry.")
    parser.add_argument("--version", required=True)
    parser.add_argument("--tarball", required=True, type=Path)
    parser.add_argument("--tarball-sha256", required=True)
    parser.add_argument("--verified", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        digest = check(args.version, args.tarball, args.tarball_sha256, args.verified)
    except RefusedError as refusal:
        print(f"attestation=REFUSED reason={refusal.reason}")
        return 1
    print(f"attestation=CHECKED version={args.version} sha256={digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
