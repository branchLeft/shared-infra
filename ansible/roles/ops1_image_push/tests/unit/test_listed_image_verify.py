"""Tests for listed_image_verify.py, the VERIFY_SCRIPT the ops1 listed-image push calls."""

from __future__ import annotations

import unittest

import listed_image_verify as tool

REF = "ghcr.io/branchleft/demo-edge@sha256:" + "a" * 64
SIGNER = "branchLeft/ghost-platform/.github/workflows/demo-edge-image.yml"


class VerifierCommand(unittest.TestCase):
    def test_passes_the_three_arguments_and_the_bundle_flag(self) -> None:
        argv = tool.verifier_command(["ignored", REF, "branchLeft/ghost-platform", SIGNER])
        self.assertEqual(
            argv,
            [tool.VERIFIER, REF, "branchLeft/ghost-platform", SIGNER, "--bundle-from-oci"],
        )

    def test_refuses_any_other_number_of_arguments(self) -> None:
        with self.assertRaises(tool.WrongArgumentsError):
            tool.verifier_command(["ignored", REF, SIGNER])


if __name__ == "__main__":
    unittest.main()
