#!/usr/bin/python3 -I
"""Verify an image was attested by this repo's expected workflow on refs/heads/main.

Fails closed: exit 0 only when gh verifies an attestation for that digest, signer and ref.
Python port of the shell program it replaces (same usage, codes, messages). Details:
scripts/verify-image-attestation.md. VERIFY_PLAIN_ERRORS=1 prints plain text, not ::error::.

Exit codes: 0 verified; 1 refused or not verified; 2 usage. No shell is run.
"""

import os
import re
import subprocess
import sys

BUNDLE_FLAG = "--bundle-from-oci"
SOURCE_REF = "refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
# Bound on the gh call: a verify that never returns is refused.
GH_TIMEOUT_SECONDS = 300

# The attestation binds a digest; a tag can move after the check. fullmatch, so a value with a
# newline is refused whole.
IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}")
REPO_RE = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")


def main(argv: list[str]) -> int:
    program = argv[0]
    if os.environ.get("VERIFY_PLAIN_ERRORS", "0") == "1":
        err = "error: "
    else:
        err = "::error::"

    args = argv[1:]
    if len(args) not in (3, 4):
        return usage(program)
    image_ref, repo, signer = args[0], args[1], args[2]
    bundle = False
    if len(args) == 4:
        if args[3] != BUNDLE_FLAG:
            print(f"{err}unknown option: {args[3]}", file=sys.stderr)
            return usage(program)
        bundle = True

    if not IMAGE_RE.fullmatch(image_ref):
        print(
            f"{err}refusing '{image_ref}': an image must be named by digest "
            "(registry/name@sha256:<64 hex>), in lower case",
            file=sys.stderr,
        )
        return 1

    if not REPO_RE.fullmatch(repo):
        print(f"{err}refusing '{repo}': expected owner/repo", file=sys.stderr)
        return 1

    # The signer must be a workflow file inside that same repository.
    prefix = f"{repo}/.github/workflows/"
    if not (signer.startswith(prefix) and len(signer) > len(prefix)):
        print(
            f"{err}refusing '{signer}': expected {repo}/.github/workflows/<file>",
            file=sys.stderr,
        )
        return 1

    # gh wants a non-empty token even with --bundle-from-oci, which makes no API call. On that
    # path only, with no token set, gh gets a fixed non-credential constant to pass its local
    # gate; verification is cryptographic. Without the flag, a real token is required and
    # refused here. The constant is never printed.
    env = dict(os.environ)
    unset = not env.get("GH_TOKEN", "") and not env.get("GITHUB_TOKEN", "")
    if bundle:
        if unset:
            env["GH_TOKEN"] = "placeholder-not-a-credential"  # noqa: S105 - gh's local gate, no secret
    elif unset:
        print(
            f"{err}refusing: verifying without --bundle-from-oci needs the GitHub API, so "
            "GH_TOKEN or GITHUB_TOKEN must hold a real token and neither is set",
            file=sys.stderr,
        )
        return 1

    command = [
        "gh",
        "attestation",
        "verify",
        f"oci://{image_ref}",
        "--repo",
        repo,
        "--signer-workflow",
        signer,
        "--source-ref",
        SOURCE_REF,
        "--cert-oidc-issuer",
        ISSUER,
        "--deny-self-hosted-runners",
    ]
    if bundle:
        command.append(BUNDLE_FLAG)

    # A gh that cannot be started, or that runs past the timeout, is a refusal like any other.
    try:
        completed = subprocess.run(  # noqa: S603 - argv is built here from constants and checked values
            command, env=env, check=False, timeout=GH_TIMEOUT_SECONDS
        )
        verified = completed.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        verified = False
    if not verified:
        print(
            f"{err}no valid attestation for {image_ref} from {signer} on refs/heads/main",
            file=sys.stderr,
        )
        return 1

    print(f"verified: {image_ref} was attested by {signer} on refs/heads/main")
    return 0


def usage(program: str) -> int:
    print(
        f"usage: {program} <registry/name@sha256:64hex> <owner/repo> "
        "<owner/repo/.github/workflows/file.yml> [--bundle-from-oci]",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
