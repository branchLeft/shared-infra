"""Tests for listed_image_verify.py, the VERIFY_SCRIPT the ops1 listed-image push calls."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import listed_image_verify as tool

REF = "ghcr.io/branchleft/demo-edge@sha256:" + "a" * 64
SIGNER = "branchLeft/ghost-platform/.github/workflows/demo-edge-image.yml"
ROLES = Path(__file__).resolve().parents[3]
VERIFIER_SOURCE = ROLES / "deploy_verifier" / "files" / "branchleft-verify-image.py"
DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"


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


class VerifierEnvironment(unittest.TestCase):
    def test_gh_and_home_are_the_ones_deploy_verifier_installs(self) -> None:
        lines = (ROLES / "deploy_verifier/vars/main.yml").read_text("utf-8").splitlines()
        self.assertIn(f"deploy_verifier_gh_dir: {tool.GH_DIR}", lines)
        self.assertIn(f"deploy_verifier_home: {tool.VERIFIER_HOME}", lines)
        self.assertIn(f"deploy_verifier_verifier_path: {tool.VERIFIER}", lines)

    def test_the_registry_key_directory_is_passed_on(self) -> None:
        env = tool.verifier_environment({"DOCKER_CONFIG": "/etc/x", "PATH": DEFAULT_PATH})
        self.assertEqual(env["DOCKER_CONFIG"], "/etc/x")

    def test_the_real_verifier_finds_gh_only_with_this_environment(self) -> None:
        """gh stands where ops1 has it, off the unit's default PATH; the real verifier is run."""
        with tempfile.TemporaryDirectory() as directory:
            gh = Path(directory) / "gh"
            gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
            unit = {"PATH": os.devnull}
            env = tool.verifier_environment(unit)
            self.assertEqual(env["PATH"].split(":")[0], tool.GH_DIR)
            env["PATH"] = env["PATH"].replace(tool.GH_DIR, directory)
            command = [sys.executable, "-I", str(VERIFIER_SOURCE)]
            command += [REF, "branchLeft/ghost-platform", SIGNER, tool.BUNDLE_FLAG]
            codes = [
                subprocess.run(command, env=one, check=False, capture_output=True).returncode  # noqa: S603
                for one in (unit, env)
            ]
        self.assertEqual(codes, [1, 0])


if __name__ == "__main__":
    unittest.main()
