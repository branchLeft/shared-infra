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

    def run_check(self, digest: str = DIGEST) -> tuple[int, str]:
        """Run the check and return its exit status and printed verdict line."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = tool.main(
                [
                    "--version",
                    VERSION,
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

    def assert_refused(self, reason: str) -> None:
        """Assert the check refused with exactly the named reason."""
        status, verdict = self.run_check()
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
        self.mutate(
            lambda r: r["verificationResult"]["statement"]["subject"][0]["digest"].update(  # type: ignore[index, call-overload]
                sha256=other
            )
        )
        status, verdict = self.run_check()
        self.assertEqual(status, 1, verdict)
        self.assertEqual(verdict, "attestation=REFUSED reason=subject_digest_differs")

    def test_subject_name_for_other_file_refuses(self) -> None:
        """An attestation that names another file refuses."""
        self.mutate(
            lambda r: r["verificationResult"]["statement"]["subject"][0].update(  # type: ignore[index, call-overload]
                name="broker-bundle-0.2.1.tar.gz"
            )
        )
        self.assert_refused("subject_name_differs")

    def test_signer_from_other_workflow_refuses(self) -> None:
        """A signer that is not the release workflow refuses."""
        self.mutate(
            lambda r: r["verificationResult"]["signature"]["certificate"].update(  # type: ignore[index, call-overload]
                buildSignerURI=f"https://github.com/branchLeft/ghost-platform/.github/workflows/ci.yml@refs/tags/{TAG}"
            )
        )
        self.assert_refused("signer_differs")

    def test_source_ref_from_other_tag_refuses(self) -> None:
        """A result built from another tag refuses."""
        self.mutate(
            lambda r: r["verificationResult"]["signature"]["certificate"].update(  # type: ignore[index, call-overload]
                sourceRepositoryRef="refs/tags/broker-v0.2.1"
            )
        )
        self.assert_refused("source_ref_differs")

    def test_source_repository_refuses(self) -> None:
        """A result built from another repository refuses."""
        self.mutate(
            lambda r: r["verificationResult"]["signature"]["certificate"].update(  # type: ignore[index, call-overload]
                sourceRepositoryURI="https://github.com/branchLeft/other"
            )
        )
        self.assert_refused("source_repo_differs")

    def test_non_push_trigger_refuses(self) -> None:
        """A build not triggered by a tag push refuses."""
        self.mutate(
            lambda r: r["verificationResult"]["signature"]["certificate"].update(  # type: ignore[index, call-overload]
                buildTrigger="workflow_dispatch"
            )
        )
        self.assert_refused("trigger_differs")

    def test_two_results_refuse(self) -> None:
        """More than one attestation result refuses rather than choosing one."""
        self.write_result(good_result() + good_result())
        self.assert_refused("verified_result_count")

    def test_not_json_refuses(self) -> None:
        """A verified result that is not JSON refuses."""
        self.write_result("not json at all")
        self.assert_refused("verified_not_json")

    def test_tarball_symlink_refuses(self) -> None:
        """A tarball given as a link refuses, even when its target is the attested file."""
        link = self.root / "link.tar.gz"
        os.symlink(self.tarball, link)
        self.tarball = link
        self.assert_refused("tarball_not_a_plain_file")


if __name__ == "__main__":
    unittest.main()
