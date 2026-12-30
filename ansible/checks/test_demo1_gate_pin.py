"""Tests for check_demo1_gate_pin.py and the owner digest key R10 allows for demo1."""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

import check_demo1_gate_pin as pin
import check_enrolment

REAL_OWNER = pin.OWNER_VARS
DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
SOURCE = "1" * 40
FILE_BYTES = {
    "demo-host/provision/demo_gate.py": b"print('gate')\n",
    "demo-host/provision/branchleft-demo-gate.service": b"[Unit]\n",
    "demo-host/provision/branchleft-demo-gate.tmpfiles": b"d /x\n",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class GateFixture:
    """A temporary tree: a pins file, copies whose bytes match the pins, an attestation."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.copies = root / "files"
        self.files: dict[str, str] = {}
        for path, data in FILE_BYTES.items():
            target = self.copies / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            self.files[path] = sha(data)
        self.pins = pin.Pins(source_sha=SOURCE, files=dict(self.files))

    def attestation(self, **overrides: object) -> pin.Attestation:
        values: dict[str, object] = {
            "image_digest": DIGEST,
            "source_sha": SOURCE,
            "files": dict(self.files),
        }
        values.update(overrides)
        return pin.Attestation(
            image_digest=str(values["image_digest"]),
            source_sha=str(values["source_sha"]),
            files=dict(values["files"]),  # type: ignore[call-overload]
        )


class PinAgreementTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fixture = GateFixture(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_check(self, owner: str, attestation: pin.Attestation | None) -> list[str]:
        return pin.disagreements(owner, self.fixture.pins, self.fixture.copies, attestation)

    def test_absent_key_is_off_and_passes_without_attestation(self) -> None:
        self.assertEqual(self.run_check("", None), [])

    def test_agreeing_attestation_passes(self) -> None:
        self.assertEqual(self.run_check(DIGEST, self.fixture.attestation()), [])

    def test_digest_disagreeing_with_attestation_is_red(self) -> None:
        problems = self.run_check(OTHER_DIGEST, self.fixture.attestation())
        self.assertTrue(any("image digest" in problem for problem in problems))

    def test_digest_set_without_attestation_is_refused(self) -> None:
        self.assertEqual(len(self.run_check(DIGEST, None)), 1)

    def test_source_sha_disagreement_is_red(self) -> None:
        problems = self.run_check(DIGEST, self.fixture.attestation(source_sha="2" * 40))
        self.assertTrue(any("source_sha" in problem for problem in problems))

    def test_file_pin_disagreement_is_red(self) -> None:
        bad = dict(self.fixture.files)
        bad["demo-host/provision/demo_gate.py"] = "0" * 64
        problems = self.run_check(DIGEST, self.fixture.attestation(files=bad))
        self.assertTrue(any("demo_gate.py pin disagrees" in problem for problem in problems))

    def test_copy_not_hashing_to_its_pin_is_red(self) -> None:
        (self.fixture.copies / "demo-host/provision/demo_gate.py").write_bytes(b"changed\n")
        problems = self.run_check(DIGEST, self.fixture.attestation())
        self.assertTrue(any("copy does not hash" in problem for problem in problems))

    def test_malformed_owner_digest_is_refused(self) -> None:
        self.assertEqual(len(self.run_check("md5:abc", self.fixture.attestation())), 1)

    def test_attested_file_with_no_pin_is_red(self) -> None:
        self.fixture.pins = pin.Pins(source_sha=SOURCE, files={})
        problems = self.run_check(DIGEST, self.fixture.attestation())
        self.assertTrue(any("attested but has no pin" in problem for problem in problems))


class OwnerKeyRuleTests(unittest.TestCase):
    """R10 allows the key for demo1, optional, and refuses a malformed value."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.base = REAL_OWNER.read_text(encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def findings_for(self, text: str) -> list[str]:
        (self.dir / "demo1.yml").write_text(text, encoding="utf-8")
        findings: list[str] = []
        check_enrolment._check_owner_vars(self.dir, {"demo1"}, findings)
        return findings

    def test_file_without_the_key_passes(self) -> None:
        self.assertEqual(self.findings_for(self.base), [])

    def test_file_with_the_key_passes(self) -> None:
        self.assertEqual(self.findings_for(self.base + f"{pin.DIGEST_KEY}: '{DIGEST}'\n"), [])

    def test_file_with_an_empty_key_passes(self) -> None:
        self.assertEqual(self.findings_for(self.base + f"{pin.DIGEST_KEY}: ''\n"), [])

    def test_malformed_value_is_refused(self) -> None:
        self.assertTrue(self.findings_for(self.base + f"{pin.DIGEST_KEY}: 'nope'\n"))


ATTESTATION_ENV = "DEMO1_GATE_ATTESTATION"


class RealRepoTests(unittest.TestCase):
    """The check on the real repository, in the state the owner file is in.

    Gate off (no digest): the pins agree. Gate on: the check needs an attestation; CI supplies one
    by setting DEMO1_GATE_ATTESTATION to its path, and the pins must then agree with it. Without
    one, the check must refuse with the no-attestation verdict; that refusal is the designed result.
    """

    def test_the_real_repository_agrees_with_its_gate_state(self) -> None:
        if pin.read_owner_digest() == "":
            self.assertEqual(pin.main([]), 0)
            return
        attestation = os.environ.get(ATTESTATION_ENV, "")
        if attestation:
            self.assertEqual(pin.main(["--attestation", attestation]), 0)
        else:
            self.assertEqual(pin.main([]), 1)


if __name__ == "__main__":
    unittest.main()
