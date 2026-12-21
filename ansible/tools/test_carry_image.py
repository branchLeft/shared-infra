"""Tests for the tool that carries a signed, digest-pinned container image to a host.

See carry_image.py for the two halves: the release side (pull by digest, verify, save) and the
host side (check the archive, load it, and prove the pinned digest is what docker lists).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import carry_image as tool

LIST = Path(tool.__file__).resolve().parent / "carried_images.json"
DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
ARCHIVE_BYTES = b"not really a tar, but its bytes are what the sha256 covers"
Answer = Callable[[Sequence[str]], "Reply"]


@dataclass(frozen=True)
class Reply:
    returncode: int = 0
    stdout: str = ""


@dataclass
class FakeRunner:
    """Answers each argv by the first scripted rule whose prefix it starts with."""

    rules: list[tuple[tuple[str, ...], Answer]] = field(default_factory=list)
    calls: list[tuple[str, ...]] = field(default_factory=list)

    def __call__(self, argv: Sequence[str]) -> Reply:
        self.calls.append(tuple(argv))
        for prefix, answer in self.rules:
            if tuple(argv[: len(prefix)]) == prefix:
                return answer(argv)
        return Reply()

    def ran(self, prefix: str) -> bool:
        words = tuple(prefix.split())
        return any(call[: len(words)] == words for call in self.calls)


def inspect_reply(digests: list[str]) -> Answer:
    listing = [
        {"Id": "sha256:" + "c" * 64, "RepoDigests": [f"demo-edge@sha256:{d}" for d in digests]}
    ]
    return lambda _argv: Reply(stdout=json.dumps(listing))


def after_load(runner: FakeRunner, digests: list[str]) -> Answer:
    """Inspect finds nothing until docker load has run, then lists the given digests."""

    def answer(argv: Sequence[str]) -> Reply:
        if not runner.ran("docker load"):
            return Reply(returncode=1)
        return inspect_reply(digests)(argv)

    return answer


def image(digest: str = DIGEST_A) -> tool.Image:
    return tool.Image(
        name="demo-edge",
        repository="ghcr.io/branchleft/demo-edge",
        digest=digest,
        repo="branchLeft/ghost-platform",
        signer="branchLeft/ghost-platform/.github/workflows/demo-edge-image.yml",
    )


class ReleaseSide(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)

    def fake_save(self, argv: Sequence[str]) -> Reply:
        Path(argv[argv.index("-o") + 1]).write_bytes(ARCHIVE_BYTES)
        return Reply()

    def test_happy_path_saves_and_records_the_archive_sha(self) -> None:
        runner = FakeRunner(
            [
                (("docker", "image", "inspect"), inspect_reply([DIGEST_A])),
                ((sys.executable,), lambda _argv: Reply()),
                (("docker", "save"), self.fake_save),
            ]
        )
        record = tool.release_prepare(image(), runner, self.work)
        self.assertEqual(record.archive.read_bytes(), ARCHIVE_BYTES)
        sidecar = json.loads(record.sidecar.read_text())
        self.assertEqual(sidecar["sha256"], hashlib.sha256(ARCHIVE_BYTES).hexdigest())
        self.assertEqual(sidecar["digest"], DIGEST_A)
        self.assertEqual(sidecar["name"], "demo-edge")
        self.assertTrue(runner.ran("docker pull --platform linux/amd64"))

    def test_unsigned_image_is_refused_before_any_save(self) -> None:
        runner = FakeRunner(
            [
                (("docker", "image", "inspect"), inspect_reply([DIGEST_A])),
                ((sys.executable,), lambda _argv: Reply(returncode=1)),
                (("docker", "save"), self.fake_save),
            ]
        )
        with self.assertRaises(tool.RefusedError):
            tool.release_prepare(image(), runner, self.work)
        self.assertFalse(runner.ran("docker save"))

    def test_verifier_is_given_the_listed_signer_and_repo(self) -> None:
        runner = FakeRunner(
            [
                (("docker", "image", "inspect"), inspect_reply([DIGEST_A])),
                ((sys.executable,), lambda _argv: Reply(returncode=1)),
            ]
        )
        with self.assertRaises(tool.RefusedError):
            tool.release_prepare(image(), runner, self.work)
        verify = next(call for call in runner.calls if call[0] == sys.executable)
        self.assertEqual(verify[-2:], ("branchLeft/ghost-platform", image().signer))
        self.assertIn("ghcr.io/branchleft/demo-edge@sha256:" + DIGEST_A, verify)

    def test_wrong_digest_after_the_pull_is_refused_before_any_save(self) -> None:
        runner = FakeRunner(
            [
                (("docker", "image", "inspect"), inspect_reply([DIGEST_B])),
                (("docker", "save"), self.fake_save),
            ]
        )
        with self.assertRaises(tool.RefusedError):
            tool.release_prepare(image(), runner, self.work)
        self.assertFalse(runner.ran("docker save"))

    def test_a_broken_save_is_refused(self) -> None:
        runner = FakeRunner(
            [
                (("docker", "image", "inspect"), inspect_reply([DIGEST_A])),
                ((sys.executable,), lambda _argv: Reply()),
                (("docker", "save"), lambda _argv: Reply(returncode=1)),
            ]
        )
        with self.assertRaises(tool.RefusedError):
            tool.release_prepare(image(), runner, self.work)


class HostSide(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.archive = self.work / "demo-edge.tar"
        self.sidecar = self.work / "demo-edge.json"
        self.archive.write_bytes(ARCHIVE_BYTES)
        self.sidecar.write_text(
            json.dumps(
                {
                    "name": "demo-edge",
                    "digest": DIGEST_A,
                    "sha256": hashlib.sha256(ARCHIVE_BYTES).hexdigest(),
                }
            )
        )

    def apply(self, runner: FakeRunner, digest: str = DIGEST_A) -> str:
        return tool.host_apply(image(digest), self.archive, self.sidecar, runner)

    def test_image_already_there_sends_nothing_and_removes_the_archive(self) -> None:
        runner = FakeRunner([(("docker", "image", "inspect"), inspect_reply([DIGEST_A]))])
        self.assertEqual(self.apply(runner), "present")
        self.assertFalse(runner.ran("docker load"))
        self.assertFalse(self.archive.exists())

    def test_happy_path_loads_checks_the_digest_and_removes_the_archive(self) -> None:
        runner = FakeRunner([])
        runner.rules = [
            (("docker", "image", "inspect"), after_load(runner, [DIGEST_A])),
            (("docker", "create"), lambda _argv: Reply(stdout="cid")),
        ]
        self.assertEqual(self.apply(runner), "loaded")
        self.assertTrue(runner.ran("docker load -i"))
        self.assertTrue(runner.ran("docker create --pull never"))
        self.assertFalse(self.archive.exists())

    def test_broken_transfer_is_refused_before_load_and_the_archive_is_removed(self) -> None:
        self.sidecar.write_text(
            json.dumps({"name": "demo-edge", "digest": DIGEST_A, "sha256": "0" * 64})
        )
        runner = FakeRunner([(("docker", "image", "inspect"), lambda _argv: Reply(returncode=1))])
        with self.assertRaises(tool.RefusedError):
            self.apply(runner)
        self.assertFalse(runner.ran("docker load"))
        self.assertFalse(self.archive.exists())

    def test_loaded_image_with_another_digest_is_refused_and_the_archive_is_removed(self) -> None:
        runner = FakeRunner([])
        runner.rules = [(("docker", "image", "inspect"), after_load(runner, [DIGEST_B]))]
        with self.assertRaises(tool.RefusedError):
            self.apply(runner)
        self.assertFalse(runner.ran("docker create"))
        self.assertFalse(self.archive.exists())

    def test_a_failed_create_probe_is_refused(self) -> None:
        runner = FakeRunner([])
        runner.rules = [
            (("docker", "image", "inspect"), after_load(runner, [DIGEST_A])),
            (("docker", "create"), lambda _argv: Reply(returncode=1)),
        ]
        with self.assertRaises(tool.RefusedError):
            self.apply(runner)
        self.assertFalse(self.archive.exists())


class TheList(unittest.TestCase):
    def test_an_empty_digest_is_not_listed(self) -> None:
        path = self.write([self.entry(digest="")])
        self.assertEqual(tool.listed(tool.load_images(path)), ())

    def test_a_malformed_digest_is_refused(self) -> None:
        with self.assertRaises(tool.RefusedError):
            tool.load_images(self.write([self.entry(digest="sha256:xyz")]))

    def test_a_signer_outside_its_repo_workflows_is_refused(self) -> None:
        entry = self.entry(digest="")
        entry["signer"] = "branchLeft/shared-infra/.github/workflows/release.yml"
        with self.assertRaises(tool.RefusedError):
            tool.load_images(self.write([entry]))

    def test_the_shipped_list_lists_nothing(self) -> None:
        self.assertEqual(tool.listed(tool.load_images(LIST)), ())

    @staticmethod
    def entry(digest: str) -> dict[str, str]:
        return {
            "name": "demo-edge",
            "repository": "ghcr.io/branchleft/demo-edge",
            "digest": digest,
            "repo": "branchLeft/ghost-platform",
            "signer": "branchLeft/ghost-platform/.github/workflows/demo-edge-image.yml",
        }

    def write(self, entries: list[dict[str, str]]) -> Path:
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, True)
        path = directory / "list.json"
        path.write_text(json.dumps({"images": entries}))
        return path


if __name__ == "__main__":
    unittest.main()
