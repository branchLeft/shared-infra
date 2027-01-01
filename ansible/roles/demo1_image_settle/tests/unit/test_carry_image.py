"""Tests for the tool that names an image the broker loaded on demo1, and proves its pin.

See carry_image.py. The broker's route loads an image by digest, so it arrives unnamed; `settle`
gives it the listed name and then checks the pinned digest, as the spool and gate roles do.
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import tempfile
import unittest
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

import carry_image as tool

LIST = tool.LIST_PATH
DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
NAMES = ("demo-edge", "branchleft/demo-edge")


@dataclass(frozen=True)
class Reply:
    returncode: int = 0
    stdout: str = ""


@dataclass
class Docker:
    """A fake docker: what an image id lists, and what the name lists once tagged."""

    digest: str = DIGEST  # the digest this load is of
    loaded_id: str | None = DIGEST  # the id of the unnamed image the load left, if any
    tagged_digest: str = DIGEST  # the digest the names list after `docker tag`
    tag_rc: int = 0
    create_rc: int = 0
    tagged: set[str] = field(default_factory=set)  # repositories that already hold a tag
    calls: list[tuple[str, ...]] = field(default_factory=list)

    def __call__(self, argv: Sequence[str]) -> Reply:
        self.calls.append(tuple(argv))
        if tuple(argv[:3]) == ("docker", "image", "inspect"):
            ref = argv[3]
            for name in NAMES:
                if ref == f"{name}@{self.digest}":
                    if name not in self.tagged:
                        return Reply(returncode=1)
                    repo_digest = f"{name}@{self.tagged_digest}"
                    listing = [{"Id": "sha256:" + "c" * 64, "RepoDigests": [repo_digest]}]
                    return Reply(stdout=json.dumps(listing))
            if ref == self.digest:
                if self.loaded_id is None:
                    return Reply(stdout="[]")
                return Reply(stdout=json.dumps([{"Id": self.loaded_id, "RepoDigests": []}]))
            return Reply(returncode=1)
        if tuple(argv[:2]) == ("docker", "tag"):
            if self.tag_rc == 0:
                self.tagged.add(argv[3].split(":")[0])
            return Reply(returncode=self.tag_rc)
        if tuple(argv[:2]) == ("docker", "create"):
            return Reply(returncode=self.create_rc, stdout="probe-id")
        return Reply()

    def ran(self, words: str) -> bool:
        prefix = tuple(words.split())
        return any(call[: len(prefix)] == prefix for call in self.calls)


def image(digest: str = DIGEST) -> tool.Image:
    return tool.Image(
        name="demo-edge",
        repository="ghcr.io/branchleft/demo-edge",
        digest=digest,
        repo="branchLeft/ghost-platform",
        signer="branchLeft/ghost-platform/.github/workflows/demo-edge-image.yml",
    )


class Settle(unittest.TestCase):
    def test_a_loaded_image_is_named_and_its_pin_proved(self) -> None:
        docker = Docker()
        self.assertEqual(tool.settle(image(), docker), "named")
        self.assertTrue(docker.ran("docker tag " + DIGEST + " demo-edge"))
        self.assertTrue(docker.ran("docker tag " + DIGEST + " " + image().local_tag))
        self.assertFalse(docker.ran("docker tag " + DIGEST + " branchleft/demo-edge "))
        self.assertTrue(docker.ran("docker create --pull never demo-edge@" + DIGEST))
        self.assertTrue(docker.ran("docker create --pull never branchleft/demo-edge@" + DIGEST))

    def test_the_slot_name_is_the_registry_path_without_its_host(self) -> None:
        self.assertEqual(image().local_name, "branchleft/demo-edge")
        self.assertEqual(image().local_reference, "branchleft/demo-edge@" + DIGEST)

    def test_an_image_already_named_with_the_pin_is_left_alone(self) -> None:
        docker = Docker(tagged=set(NAMES))
        self.assertEqual(tool.settle(image(), docker), "present")
        self.assertFalse(docker.ran("docker tag"))

    def test_an_image_with_only_the_listed_name_gets_the_slot_name(self) -> None:
        docker = Docker(tagged={"demo-edge"})
        self.assertEqual(tool.settle(image(), docker), "named")
        self.assertTrue(docker.ran("docker tag " + DIGEST + " " + image().local_tag))

    def test_settling_a_second_digest_gives_it_its_own_slot_tag(self) -> None:
        first = Docker()
        tool.settle(image(), first)
        second = Docker(digest=OTHER, loaded_id=OTHER, tagged_digest=OTHER)
        tool.settle(image(digest=OTHER), second)
        first_tag = image().local_tag
        second_tag = image(digest=OTHER).local_tag
        self.assertNotEqual(first_tag, second_tag)
        self.assertTrue(first.ran("docker tag " + DIGEST + " " + first_tag))
        self.assertTrue(second.ran("docker tag " + OTHER + " " + second_tag))
        self.assertFalse(second.ran("docker tag " + OTHER + " " + first_tag))

    def test_no_loaded_image_with_that_id_is_refused_before_any_tag(self) -> None:
        docker = Docker(loaded_id=None)
        with self.assertRaisesRegex(tool.RefusedError, "not_loaded"):
            tool.settle(image(), docker)
        self.assertFalse(docker.ran("docker tag"))

    def test_an_image_of_another_id_is_refused_before_any_tag(self) -> None:
        docker = Docker(loaded_id=OTHER)
        with self.assertRaisesRegex(tool.RefusedError, "not_loaded"):
            tool.settle(image(), docker)
        self.assertFalse(docker.ran("docker tag"))

    def test_a_name_that_lists_another_digest_after_the_tag_is_refused(self) -> None:
        docker = Docker(tagged_digest=OTHER)
        with self.assertRaisesRegex(tool.RefusedError, "loaded_digest_mismatch"):
            tool.settle(image(), docker)

    def test_a_failed_tag_is_refused(self) -> None:
        with self.assertRaisesRegex(tool.RefusedError, "tag_failed"):
            tool.settle(image(), Docker(tag_rc=1))

    def test_a_failed_create_probe_is_refused(self) -> None:
        with self.assertRaisesRegex(tool.RefusedError, "create_probe_failed"):
            tool.settle(image(), Docker(create_rc=1))

    def test_an_unlisted_image_is_refused_and_docker_is_not_asked(self) -> None:
        docker = Docker()
        with self.assertRaisesRegex(tool.RefusedError, "not_listed"):
            tool.settle(image(digest=""), docker)
        self.assertEqual(docker.calls, [])


class SettleAll(unittest.TestCase):
    def test_a_loaded_listed_image_is_named_and_reported(self) -> None:
        docker = Docker()
        self.assertEqual(tool.settle_all([image()], docker), [("demo-edge", "named")])

    def test_an_image_not_loaded_yet_is_a_wait_not_a_failure(self) -> None:
        docker = Docker(loaded_id=None)
        self.assertEqual(tool.settle_all([image()], docker), [("demo-edge", "not_loaded")])
        self.assertFalse(docker.ran("docker tag"))

    def test_a_refused_check_is_reported_with_its_reason(self) -> None:
        docker = Docker(tag_rc=1)
        self.assertEqual(tool.settle_all([image()], docker), [("demo-edge", "tag_failed")])

    def test_the_command_exits_nonzero_only_on_a_refusal(self) -> None:
        self.assertEqual(tool.exit_code([("demo-edge", "named")]), 0)
        self.assertEqual(tool.exit_code([("demo-edge", "not_loaded")]), 0)
        self.assertEqual(tool.exit_code([("demo-edge", "tag_failed")]), 1)
        self.assertEqual(tool.exit_code([]), 0)


class TheList(unittest.TestCase):
    def test_the_shipped_list_lists_the_site_and_the_sidecar(self) -> None:
        listed = {image.name: image.digest for image in tool.listed(tool.load_images(LIST))}
        self.assertEqual(
            listed,
            {
                "ghost-tenant": (
                    "sha256:8c9f2dc488c03454609e6573674f10f27ca162a440ff3f5910eaab48bafd9f3d"
                ),
                "drain-sidecar": (
                    "sha256:d181d72055ab1e0c30c11c65595e1b79206fd5cdf519ab06d17271107eb0b954"
                ),
                "mailgun-shim": (
                    "sha256:42220a0003cbe13f5f397ee9948f6bd28b6c72f23edcb81c2c12a2f9b396d689"
                ),
                "demo-edge": (
                    "sha256:9dd44edaf5ac542bd4ac1c55d0f761a40b5d5531e31c9b78f5f5477ac325324d"
                ),
                "demo-gate": (
                    "sha256:59f2a29b7b4d6b0b8f800eabc713ec833c7a405e7f3402a89ca95d251e311c26"
                ),
            },
        )

    def test_the_shipped_list_digests_are_the_ones_the_host_pins_name(self) -> None:
        ansible = Path(__file__).resolve().parents[4]
        ops1 = (ansible / "owner_vars" / "ops1.yml").read_text()
        demo1_build = (ansible / "roles" / "demo1_build" / "defaults" / "main.yml").read_text()
        site = re.search(r"^demo_lifecycle_image_digest: '(sha256:[0-9a-f]{64})'", ops1, re.M)
        sidecar = re.search(
            r"^demo1_build_sidecar_digest: (sha256:[0-9a-f]{64})", demo1_build, re.M
        )
        assert site is not None and sidecar is not None
        by_name = {image.name: image.digest for image in tool.load_images(LIST)}
        self.assertEqual(by_name["ghost-tenant"], site.group(1))
        self.assertEqual(by_name["drain-sidecar"], sidecar.group(1))

    def test_the_spool_image_is_listed_with_its_attested_digest(self) -> None:
        by_name = {image.name: image for image in tool.load_images(LIST)}
        self.assertEqual(by_name["mailgun-shim"].repository, "ghcr.io/branchleft/mailgun-shim")
        self.assertEqual(
            by_name["mailgun-shim"].signer,
            "branchLeft/ghost-platform/.github/workflows/mailgun-shim-image.yml",
        )

    def test_a_malformed_digest_is_refused(self) -> None:
        with self.assertRaisesRegex(tool.RefusedError, "image_digest"):
            tool.load_images(self.write(entry(digest="sha256:xyz")))

    def test_a_repository_that_is_not_the_name_is_refused(self) -> None:
        with self.assertRaisesRegex(tool.RefusedError, "image_repository"):
            tool.load_images(self.write(entry(repository="ghcr.io/branchleft/other")))

    def test_a_signer_outside_its_repo_is_refused(self) -> None:
        signer = "branchLeft/shared-infra/.github/workflows/release.yml"
        with self.assertRaisesRegex(tool.RefusedError, "image_signer_outside_repo"):
            tool.load_images(self.write(entry(signer=signer)))

    def write(self, values: dict[str, str]) -> Path:
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, True)
        path = directory / "list.json"
        path.write_text(json.dumps({"images": [values]}))
        return path


def entry(**changes: str) -> dict[str, str]:
    values = {
        "name": "demo-edge",
        "repository": "ghcr.io/branchleft/demo-edge",
        "digest": DIGEST,
        "repo": "branchLeft/ghost-platform",
        "signer": "branchLeft/ghost-platform/.github/workflows/demo-edge-image.yml",
    }
    values.update(changes)
    return values


class ShippedListToSettleStep(unittest.TestCase):
    """The whole link: the shipped list, read as the timer reads it, is named by settle-all."""

    def test_settle_all_names_every_shipped_entry_with_a_digest(self) -> None:
        host = Loaded()
        results = dict(tool.settle_all(tool.listed(tool.load_images(LIST)), host))
        self.assertEqual(results["ghost-tenant"], "named")
        self.assertEqual(results["drain-sidecar"], "named")
        self.assertEqual(results["mailgun-shim"], "named")
        self.assertEqual(tool.exit_code(list(results.items())), 0)

    def test_the_settle_command_the_timer_runs_names_the_site_image(self) -> None:
        host = Loaded()
        out = io.StringIO()
        with mock.patch.object(tool, "run", host), contextlib.redirect_stdout(out):
            code = tool.main(["settle-all"])
        self.assertEqual(code, 0)
        self.assertIn("ghost-tenant: named", out.getvalue())
        self.assertIn(
            "branchleft/ghost-tenant:"
            "sha256-8c9f2dc488c03454609e6573674f10f27ca162a440ff3f5910eaab48bafd9f3d",
            host.tags,
        )


@dataclass
class Loaded:
    """A docker host: each listed digest is loaded unnamed; a tag names it at the digest."""

    tags: list[str] = field(default_factory=list)
    pinned: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.loaded = {image.digest for image in tool.listed(tool.load_images(LIST))}

    def __call__(self, argv: Sequence[str]) -> Reply:
        if tuple(argv[:3]) == ("docker", "image", "inspect"):
            ref = argv[3]
            if ref in self.pinned:
                return Reply(
                    stdout=json.dumps([{"Id": "sha256:" + "c" * 64, "RepoDigests": [ref]}])
                )
            if ref in self.loaded:
                return Reply(stdout=json.dumps([{"Id": ref, "RepoDigests": []}]))
            return Reply(returncode=1)
        if tuple(argv[:2]) == ("docker", "tag"):
            digest, name = argv[2], argv[3]
            self.tags.append(name)
            self.pinned.add(f"{name.split(':')[0]}@{digest}")
            return Reply()
        if tuple(argv[:2]) == ("docker", "create"):
            return Reply(stdout="probe-id")
        return Reply()


if __name__ == "__main__":
    unittest.main()
