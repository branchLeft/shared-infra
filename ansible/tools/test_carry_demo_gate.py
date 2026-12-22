"""Tests for carry_demo_gate.py: a bad attestation or source must refuse, a good one must pass.

Each refusal test changes exactly one thing in an otherwise good fixture and asserts the reason
code that names that mechanism, and that no pin file changed, so a red run says which check
went missing.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

import carry_demo_gate as tool

COMMIT = "a" * 40
DIGEST_HEX = "b" * 64
DIGEST = f"sha256:{DIGEST_HEX}"
OTHER_HEX = "c" * 64
PIN_FILES = {
    "demo-host/provision/demo_gate.py": b"gate program bytes\n",
    "demo-host/provision/branchleft-demo-gate.service": b"unit bytes\n",
    "demo-host/provision/branchleft-demo-gate.tmpfiles": b"tmpfiles bytes\n",
}
OLD_HEX = "0" * 64
DEFAULTS_TEXT = "---\n# comment\ndemo1_gate_image_digest: ''\n---\n"
VARS_TEXT = (
    "---\n"
    "demo1_gate_source_sha: " + "1" * 40 + "\n"
    "demo1_gate_files:\n"
    "  - path: demo-host/provision/demo_gate.py\n"
    f"    sha256: {OLD_HEX}\n"
    "  - path: demo-host/provision/branchleft-demo-gate.service\n"
    f"    sha256: {OLD_HEX}\n"
    "  - path: demo-host/provision/branchleft-demo-gate.tmpfiles\n"
    f"    sha256: {OLD_HEX}\n"
)


def good_result() -> list[dict[str, object]]:
    """Return one verified attestation result, shaped as `gh attestation verify` prints it."""
    return [
        {
            "verificationResult": {
                "statement": {"subject": [{"name": "demo-gate", "digest": {"sha256": DIGEST_HEX}}]},
                "signature": {
                    "certificate": {
                        "buildSignerURI": tool.SIGNER_URI,
                        "sourceRepositoryURI": tool.REPO_URI,
                        "sourceRepositoryRef": tool.SOURCE_REF,
                        "sourceRepositoryDigest": COMMIT,
                        "runnerEnvironment": "github-hosted",
                    },
                },
            },
        },
    ]


def certificate_path(result: list[dict[str, object]], part: str) -> dict[str, object]:
    """Return one part of the attestation result, for a test to change in place.

    `part` is "statement" for the subject list's object, or "certificate" for the signing
    certificate. Refuses through the tool's own type check, so a wrong fixture fails loudly.
    """
    verification = tool.as_object(result[0]["verificationResult"])
    if part == "statement":
        return tool.as_object(verification["statement"])
    signature = tool.as_object(verification["signature"])
    return tool.as_object(signature["certificate"])


def sha(content: bytes) -> str:
    """Return the sha256 hex digest of some bytes."""
    return hashlib.sha256(content).hexdigest()


class Fixture:
    """A temporary role directory, a source checkout and a verify output, all good to start."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.role = root / "role"
        self.source = root / "source"
        self.verified = root / "verified.json"
        (self.role / "defaults").mkdir(parents=True)
        (self.role / "vars").mkdir(parents=True)
        (self.role / "files").mkdir(parents=True)
        (self.role / "defaults" / "main.yml").write_text(DEFAULTS_TEXT, encoding="utf-8")
        (self.role / "vars" / "main.yml").write_text(VARS_TEXT, encoding="utf-8")
        (self.role / "files" / "sentinel.txt").write_text("untouched\n", encoding="utf-8")
        for name, content in PIN_FILES.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.set_result(good_result())

    def set_result(self, result: object) -> None:
        """Write a verify output to the verified file."""
        self.verified.write_text(json.dumps(result), encoding="utf-8")

    def snapshot(self) -> dict[str, bytes]:
        """Return the bytes of every file under the role, for a before-and-after comparison."""
        return {
            str(path.relative_to(self.role)): path.read_bytes()
            for path in sorted(self.role.rglob("*"))
            if path.is_file()
        }

    def run(self, *, write: bool = True) -> list[str]:
        """Run the carry on this fixture."""
        return tool.carry(self.role, DIGEST, self.verified, self.source, write=write)


class CarryTests(unittest.TestCase):
    """Each refusal, the write, and the no-change case."""

    def setUp(self) -> None:
        """Make a fixture in a temporary directory that is removed after each test."""
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.fixture = Fixture(Path(self._temp.name))

    def assert_refused(self, reason: str, *, write: bool = True) -> None:
        """Assert the carry refuses with this reason and changes no file under the role."""
        before = self.fixture.snapshot()
        with self.assertRaises(tool.RefusedError) as caught:
            self.fixture.run(write=write)
        self.assertEqual(reason, caught.exception.reason)
        self.assertEqual(before, self.fixture.snapshot())

    def test_check_names_the_values_and_writes_nothing(self) -> None:
        """A dry run reads the attestation and the sources, and changes no file."""
        before = self.fixture.snapshot()
        lines = self.fixture.run(write=False)
        self.assertTrue(lines[0].startswith("carry=CHECKED"))
        self.assertIn(COMMIT, lines[0])
        self.assertEqual(before, self.fixture.snapshot())

    def test_write_changes_only_the_two_pin_files(self) -> None:
        """Write mode sets the digest, commit and hashes, and touches no other file."""
        before = self.fixture.snapshot()
        lines = self.fixture.run(write=True)
        self.assertTrue(lines[0].startswith("carry=WRITTEN"))
        after = self.fixture.snapshot()
        changed = {name for name in before if before[name] != after.get(name)}
        self.assertEqual({"defaults/main.yml", "vars/main.yml"}, changed)
        defaults = (self.fixture.role / "defaults" / "main.yml").read_text(encoding="utf-8")
        self.assertIn(f"demo1_gate_image_digest: 'sha256:{DIGEST_HEX}'", defaults)
        vars_text = (self.fixture.role / "vars" / "main.yml").read_text(encoding="utf-8")
        self.assertIn(f"demo1_gate_source_sha: {COMMIT}", vars_text)
        for content in PIN_FILES.values():
            self.assertIn(f"    sha256: {sha(content)}", vars_text)

    def test_second_run_with_the_same_values_is_unchanged(self) -> None:
        """Pins that already name this image and these files: exit cleanly, write nothing."""
        self.fixture.run(write=True)
        before = self.fixture.snapshot()
        lines = self.fixture.run(write=True)
        self.assertTrue(lines[0].startswith("carry=UNCHANGED"))
        self.assertEqual(before, self.fixture.snapshot())

    def test_refuses_when_attestation_is_not_json(self) -> None:
        """Verify output that is not JSON means the attestation did not verify."""
        self.fixture.verified.write_text("not json", encoding="utf-8")
        self.assert_refused("attestation_not_verified")

    def test_refuses_when_verify_output_is_empty(self) -> None:
        """No verified result at all is refused."""
        self.fixture.set_result([])
        self.assert_refused("attestation_not_verified")

    def test_refuses_when_there_are_two_subjects(self) -> None:
        """More than one subject is refused, whatever the first one says."""
        result = good_result()
        statement = certificate_path(result, "statement")
        statement["subject"] = [
            {"name": "demo-gate", "digest": {"sha256": DIGEST_HEX}},
            {"name": "demo-gate", "digest": {"sha256": OTHER_HEX}},
        ]
        self.fixture.set_result(result)
        self.assert_refused("subject_count")

    def test_refuses_when_attested_digest_is_not_the_pushed_one(self) -> None:
        """The subject digest must equal the digest the carry was asked to pin."""
        result = good_result()
        statement = certificate_path(result, "statement")
        statement["subject"] = [{"name": "demo-gate", "digest": {"sha256": OTHER_HEX}}]
        self.fixture.set_result(result)
        self.assert_refused("subject_digest_differs")

    def test_refuses_when_signer_is_another_workflow(self) -> None:
        """The attestation must name the demo-gate image workflow on main, not another signer."""
        result = good_result()
        certificate = certificate_path(result, "certificate")
        certificate["buildSignerURI"] = tool.SIGNER_URI.replace("demo-gate-image", "other")
        self.fixture.set_result(result)
        self.assert_refused("signer_differs")

    def test_refuses_a_digest_argument_that_is_malformed(self) -> None:
        """The digest argument must be sha256 followed by 64 lower-case hex digits."""
        with self.assertRaises(tool.RefusedError) as caught:
            tool.carry(
                self.fixture.role,
                "sha256:XYZ",
                self.fixture.verified,
                self.fixture.source,
                write=True,
            )
        self.assertEqual("digest_malformed", caught.exception.reason)

    def test_refuses_when_source_commit_is_not_established(self) -> None:
        """A source commit that is missing or not 40 hex digits is refused before any write."""
        result = good_result()
        certificate = certificate_path(result, "certificate")
        certificate["sourceRepositoryDigest"] = "not-a-commit"
        self.fixture.set_result(result)
        self.assert_refused("source_commit_unestablished")

    def test_refuses_when_a_pinned_source_file_is_missing(self) -> None:
        """A missing source file means its hash cannot be established."""
        (self.fixture.source / "demo-host/provision/demo_gate.py").unlink()
        self.assert_refused("source_file_missing")

    def test_refuses_when_a_pinned_source_file_is_a_link(self) -> None:
        """A source file that is a symbolic link is refused, not followed."""
        target = self.fixture.source / "demo-host/provision/demo_gate.py"
        real = self.fixture.root / "elsewhere.py"
        real.write_bytes(PIN_FILES["demo-host/provision/demo_gate.py"])
        target.unlink()
        os.symlink(real, target)
        self.assert_refused("source_file_symlink")

    def test_refuses_when_the_defaults_pin_file_is_missing(self) -> None:
        """A missing pin file is refused and nothing is created in its place."""
        (self.fixture.role / "defaults" / "main.yml").unlink()
        with self.assertRaises(tool.RefusedError) as caught:
            self.fixture.run(write=True)
        self.assertEqual("pin_file_missing", caught.exception.reason)
        self.assertFalse((self.fixture.role / "defaults" / "main.yml").exists())

    def test_refuses_when_the_vars_pin_file_is_a_link(self) -> None:
        """A pin file that is a symbolic link is refused, and its target is not written."""
        vars_path = self.fixture.role / "vars" / "main.yml"
        target = self.fixture.root / "vars-target.yml"
        target.write_text(VARS_TEXT, encoding="utf-8")
        vars_path.unlink()
        os.symlink(target, vars_path)
        before = target.read_text(encoding="utf-8")
        with self.assertRaises(tool.RefusedError) as caught:
            self.fixture.run(write=True)
        self.assertEqual("pin_file_symlink", caught.exception.reason)
        self.assertEqual(before, target.read_text(encoding="utf-8"))

    def test_refuses_when_the_defaults_pin_line_has_another_shape(self) -> None:
        """A digest line that is not the role's quoted shape is refused."""
        path = self.fixture.role / "defaults" / "main.yml"
        path.write_text(DEFAULTS_TEXT.replace("''", "42"), encoding="utf-8")
        self.assert_refused("defaults_shape")

    def test_refuses_when_a_pinned_path_has_no_hash_line(self) -> None:
        """A pinned path with no hash line in the shape the role reads is refused."""
        path = self.fixture.role / "vars" / "main.yml"
        path.write_text(
            VARS_TEXT.replace("    sha256: " + OLD_HEX, "    sha256: x", 1), encoding="utf-8"
        )
        self.assert_refused("vars_shape")


class MainTests(unittest.TestCase):
    """The command line: a refusal prints its reason code and exits 1; a usage error exits 2."""

    def test_refusal_prints_only_the_reason_code(self) -> None:
        """A refusal prints one line of reason code, and returns 1."""
        with tempfile.TemporaryDirectory() as temp:
            fixture = Fixture(Path(temp))
            fixture.set_result([])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                status = tool.main(
                    [
                        "--digest",
                        DIGEST,
                        "--verified",
                        str(fixture.verified),
                        "--source-root",
                        str(fixture.source),
                        "--role-dir",
                        str(fixture.role),
                    ]
                )
            self.assertEqual(1, status)
            self.assertEqual("carry=REFUSED reason=attestation_not_verified\n", out.getvalue())

    def test_unknown_argument_is_a_usage_error_that_echoes_nothing(self) -> None:
        """An unknown argument exits 2 and prints only the usage reason, never the value."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = tool.main(["--no-such-flag", "secret-looking-value"])
        self.assertEqual(2, status)
        self.assertEqual("carry=REFUSED reason=usage_error\n", out.getvalue())
