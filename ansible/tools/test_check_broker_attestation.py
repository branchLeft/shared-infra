"""Tests for check_broker_attestation.py: a bad attestation must refuse, a good one must pass.

Each refusal test changes exactly one thing in an otherwise good result and asserts the reason
code that names that mechanism, so a red run says which check went missing.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

import check_broker_attestation as tool

VERSION = "0.2.2"
TAG = f"broker-v{VERSION}"
TARBALL_NAME = f"broker-bundle-{VERSION}.tar.gz"
BODY = b"deterministic broker bundle bytes\n"
DIGEST = hashlib.sha256(BODY).hexdigest()
COMMIT = "567033aad2e12092935e295691f18b1b0c7a401c"


def good_result() -> list[dict[str, object]]:
    """Return one verified attestation result, shaped as `gh attestation verify` prints it."""
    return [
        {
            "verificationResult": {
                "statement": {
                    "subject": [{"name": TARBALL_NAME, "digest": {"sha256": DIGEST}}],
                },
                "signature": {
                    "certificate": {
                        "buildSignerURI": (
                            "https://github.com/branchLeft/ghost-platform"
                            f"/.github/workflows/broker-release.yml@refs/tags/{TAG}"
                        ),
                        "sourceRepositoryURI": "https://github.com/branchLeft/ghost-platform",
                        "sourceRepositoryRef": f"refs/tags/{TAG}",
                        "sourceRepositoryDigest": COMMIT,
                        "buildTrigger": "push",
                        "runnerEnvironment": "github-hosted",
                    },
                },
            },
        },
    ]


class ShapeError(TypeError):
    """A test result has the wrong shape for the helper that reads it."""


def as_object(value: object) -> dict[str, object]:
    """Return the value itself, not a copy, so a test's change reaches the result.

    Raises:
        ShapeError: if the value is not a JSON object.
    """
    if not isinstance(value, dict):
        raise ShapeError
    return value


def certificate_of(result: dict[str, object]) -> dict[str, object]:
    """Return the certificate object of one attestation result, for a test to change."""
    return as_object(tool.field(result, "verificationResult", "signature", "certificate"))


def subjects_of(result: dict[str, object]) -> list[object]:
    """Return the subject list of one attestation result, for a test to change.

    Raises:
        ShapeError: if the subject field is not a list.
    """
    statement = as_object(tool.field(result, "verificationResult", "statement"))
    subjects = statement["subject"]
    if not isinstance(subjects, list):
        raise ShapeError
    return subjects


class CheckBrokerAttestationTest(unittest.TestCase):
    """Runs the check's command-line entry point on files written to a temporary directory."""

    def setUp(self) -> None:
        """Make a temporary directory holding a good tarball and a good result."""
        self._dir = tempfile.TemporaryDirectory()
        self.root = Path(self._dir.name)
        self.tarball = self.root / TARBALL_NAME
        self.tarball.write_bytes(BODY)
        self.verified = self.root / "verified.json"
        self.write_result(good_result())

    def tearDown(self) -> None:
        """Remove the temporary directory."""
        self._dir.cleanup()

    def write_result(self, result: object) -> None:
        """Write the verified result as JSON, or as raw text if given a str."""
        if isinstance(result, str):
            self.verified.write_text(result)
        else:
            self.verified.write_text(json.dumps(result))

    def run_check(self, digest: str = DIGEST, version: str = VERSION) -> tuple[int, str]:
        """Run the check and return its exit status and printed verdict line."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = tool.main(
                [
                    "--version",
                    version,
                    "--tarball",
                    str(self.tarball),
                    "--tarball-sha256",
                    digest,
                    "--verified",
                    str(self.verified),
                ]
            )
        return status, out.getvalue().strip()

    def mutate(self, change: Callable[[dict[str, object]], None]) -> None:
        """Change the first result in place, then write it back."""
        result = good_result()
        change(result[0])
        self.write_result(result)

    def assert_refused(self, reason: str, digest: str = DIGEST, version: str = VERSION) -> None:
        """Assert the check refused with exactly the named reason."""
        status, verdict = self.run_check(digest=digest, version=version)
        self.assertEqual(status, 1, verdict)
        self.assertEqual(verdict, f"attestation=REFUSED reason={reason}")

    def test_good_release_passes(self) -> None:
        """A result that names this tarball, workflow and tag passes."""
        status, verdict = self.run_check()
        self.assertEqual(status, 0, verdict)
        self.assertTrue(verdict.startswith("attestation=CHECKED"), verdict)

    def test_tarball_bytes_changed_refuses(self) -> None:
        """Changing one byte of the file on disk refuses, even with an unchanged attestation."""
        self.tarball.write_bytes(BODY + b"x")
        self.assert_refused("tarball_digest_differs")

    def test_attested_digest_for_other_bytes_refuses(self) -> None:
        """An attestation whose subject names another digest refuses."""
        other = "0" * 64

        def change(result: dict[str, object]) -> None:
            as_object(as_object(subjects_of(result)[0])["digest"]).update(sha256=other)

        self.mutate(change)
        self.assert_refused("subject_digest_differs")

    def test_subject_name_for_other_file_refuses(self) -> None:
        """An attestation that names another file refuses."""
        other_name = "broker-bundle-0.2.1.tar.gz"
        self.mutate(lambda r: as_object(subjects_of(r)[0]).update(name=other_name))
        self.assert_refused("subject_name_differs")

    def test_subject_count_refuses(self) -> None:
        """An attestation with two subjects refuses rather than choosing one."""

        def change(result: dict[str, object]) -> None:
            subjects = subjects_of(result)
            subjects.append(subjects[0])

        self.mutate(change)
        self.assert_refused("subject_count")

    def test_signer_from_other_workflow_refuses(self) -> None:
        """A signer that is not the release workflow refuses."""
        ci_signer = (
            "https://github.com/branchLeft/ghost-platform/.github/workflows/ci.yml"
            f"@refs/tags/{TAG}"
        )
        self.mutate(lambda r: certificate_of(r).update(buildSignerURI=ci_signer))
        self.assert_refused("signer_differs")

    def test_source_ref_from_other_tag_refuses(self) -> None:
        """A result built from another tag refuses."""
        other_ref = "refs/tags/broker-v0.2.1"
        self.mutate(lambda r: certificate_of(r).update(sourceRepositoryRef=other_ref))
        self.assert_refused("source_ref_differs")

    def test_source_repository_refuses(self) -> None:
        """A result built from another repository refuses."""
        other_repo = "https://github.com/branchLeft/other"
        self.mutate(lambda r: certificate_of(r).update(sourceRepositoryURI=other_repo))
        self.assert_refused("source_repo_differs")

    def test_source_digest_malformed_refuses(self) -> None:
        """A source commit that is not a 40-character lowercase hex value refuses."""
        self.mutate(lambda r: certificate_of(r).update(sourceRepositoryDigest="not-a-commit"))
        self.assert_refused("source_digest_malformed")

    def test_non_push_trigger_refuses(self) -> None:
        """A build not triggered by a tag push refuses."""
        self.mutate(lambda r: certificate_of(r).update(buildTrigger="workflow_dispatch"))
        self.assert_refused("trigger_differs")

    def test_runner_differs_refuses(self) -> None:
        """A build that ran on a self-hosted runner refuses."""
        self.mutate(lambda r: certificate_of(r).update(runnerEnvironment="self-hosted"))
        self.assert_refused("runner_differs")

    def test_two_results_refuse(self) -> None:
        """More than one attestation result refuses rather than choosing one."""
        self.write_result(good_result() + good_result())
        self.assert_refused("verified_result_count")

    def test_not_json_refuses(self) -> None:
        """A verified result that is not JSON refuses."""
        self.write_result("not json at all")
        self.assert_refused("verified_not_json")

    def test_version_pattern_refuses(self) -> None:
        """A version that is not MAJOR.MINOR.PATCH refuses before any file is read."""
        self.assert_refused("version_not_major_minor_patch", version="0.2")

    def test_digest_pattern_refuses(self) -> None:
        """A digest that is not 64 lowercase hex digits refuses before any file is read."""
        self.assert_refused("digest_not_64_lower_hex", digest=DIGEST.upper())

    def test_tarball_symlink_refuses(self) -> None:
        """A tarball given as a link refuses, even when its target is the attested file."""
        link = self.root / "link.tar.gz"
        os.symlink(self.tarball, link)
        self.tarball = link
        self.assert_refused("tarball_not_a_plain_file")


if __name__ == "__main__":
    unittest.main()
