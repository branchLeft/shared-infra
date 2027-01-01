"""Tests for carry_demo_gate.py: each refusal names its own mechanism, and a good fixture passes.

Every refusal has a test that changes one thing in an otherwise good fixture and asserts the reason
code for that thing, and that no file changed. The carry tests answer the tool's git calls from a
fake commit; the real-git tests build a small repository in a temporary directory and read it
through the tool's own git functions. The scratch-role tests copy the real role and owner values
into a temporary directory first, so they pass whether or not a real carry has written to them.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import carry_demo_gate as tool

COMMIT = "a" * 40
DIGEST_HEX = "b" * 64
DIGEST = f"sha256:{DIGEST_HEX}"
OTHER_HEX = "c" * 64
OLD_HEX = "0" * 64
PATH_A = "demo-host/provision/demo_gate.py"
PIN_FILES = {
    PATH_A: b"gate program bytes\n",
    "demo-host/provision/branchleft-demo-gate.service": b"unit bytes\n",
    "demo-host/provision/branchleft-demo-gate.tmpfiles": b"tmpfiles bytes\n",
}
OLD_COPY = b"an earlier copy\n"
OWNER_TEXT = "# owner values\nhost_tls_identity_peer_cert: ''\n"
DEFAULTS_TEXT = "---\ndemo1_gate_image_digest: ''\n"
DIGEST_KEY = "demo1_gate_image_digest:"
DIGEST_LINE = f"{DIGEST_KEY} 'sha256:{DIGEST_HEX}'"
CARRIED_TEXT = (
    "{\n"
    '  "images": [\n'
    "    {\n"
    '      "name": "demo-edge",\n'
    '      "digest": "sha256:' + "9" * 64 + '"\n'
    "    },\n"
    "    {\n"
    '      "name": "demo-gate",\n'
    '      "repository": "ghcr.io/branchleft/demo-gate",\n'
    '      "digest": "sha256:' + OLD_HEX + '",\n'
    '      "repo": "branchLeft/ghost-platform"\n'
    "    }\n"
    "  ]\n"
    "}\n"
)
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
# The real role and the real owner values, found from this file: ansible/tools/ -> ansible/.
REAL_ROLE = Path(__file__).resolve().parents[1] / "roles" / "demo1_gate"
REAL_OWNER = Path(__file__).resolve().parents[1] / "owner_vars" / "demo1.yml"
REAL_CARRIED = Path(__file__).resolve().parents[1] / "images" / "carried_images.json"
REAL_REPLACE = tool.replace_file


def subject_entry(name: str = tool.IMAGE_NAME, digest: object = None) -> dict[str, object]:
    """Return one subject of an attestation: the image name and its sha256 digest."""
    return {"name": name, "digest": {"sha256": DIGEST_HEX} if digest is None else digest}


def certificate(**changes: object) -> dict[str, object]:
    """Return the signing certificate of a good attestation, with some fields changed."""
    fields: dict[str, object] = {
        "buildSignerURI": tool.SIGNER_URI,
        "sourceRepositoryURI": tool.REPO_URI,
        "sourceRepositoryRef": tool.SOURCE_REF,
        "sourceRepositoryDigest": COMMIT,
        "buildTrigger": "push",
        "runnerEnvironment": "github-hosted",
    }
    fields.update(changes)
    return fields


def attestation(
    subjects: list[object] | None = None, cert: dict[str, object] | None = None
) -> list[object]:
    """Return a verify output with one verified result, shaped as `gh attestation verify` prints."""
    return [
        {
            "verificationResult": {
                "statement": {"subject": subjects or [subject_entry()]},
                "signature": {"certificate": cert or certificate()},
            }
        }
    ]


def snapshot(root: Path) -> dict[str, bytes]:
    """Return the bytes of every file under a directory, by relative path."""
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def listed_demo_gate_digest(path: Path) -> str:
    """Return the demo-gate digest hex in a carried list, read as JSON."""
    images = json.loads(path.read_text(encoding="utf-8"))["images"]
    digest = next(item["digest"] for item in images if item["name"] == "demo-gate")
    return digest.removeprefix("sha256:")


def without_digest_lines(lines: list[str]) -> list[str]:
    """Return the lines of an owner values file with every digest-key line removed."""
    return [line for line in lines if not line.startswith(DIGEST_KEY)]


class Flaky:
    """Stands in for the tool's replace_file: fails on the numbered calls, writes the rest."""

    def __init__(self, fail_on: set[int]) -> None:
        self.fail_on = fail_on
        self.calls = 0

    def __call__(self, path: Path, content: bytes) -> None:
        self.calls += 1
        if self.calls in self.fail_on:
            raise OSError
        REAL_REPLACE(path, content)


class FakeGit:
    """Answers the tool's three git calls from a set of commits and the files committed in them."""

    def __init__(self) -> None:
        self.commits: set[str] = {COMMIT}
        self.files: dict[str, bytes] = dict(PIN_FILES)
        self.modes: dict[str, tuple[str, str]] = {}

    def commit_exists(self, root: Path, commit: str) -> bool:
        """Return whether the fake repository holds the commit."""
        return commit in self.commits

    def entry(self, root: Path, commit: str, path: str) -> tuple[str, str] | None:
        """Return the mode and type of a committed path, or None if it is not in the commit."""
        if commit not in self.commits or path not in self.files:
            return None
        return self.modes.get(path, ("100644", "blob"))

    def blob(self, root: Path, commit: str, path: str) -> bytes:
        """Return the committed bytes of a path."""
        return self.files[path]


def use_git(case: unittest.TestCase, git: FakeGit) -> None:
    """Route the tool's three git calls to a fake for the rest of one test."""
    case.enterContext(
        mock.patch.multiple(
            tool,
            git_commit_exists=git.commit_exists,
            git_entry=git.entry,
            git_blob=git.blob,
        )
    )


class Fixture:
    """A temporary role, owner values, fake repository and verify output, all good to start."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.role = root / "role"
        self.owner = root / "owner_vars" / "demo1.yml"
        self.carried = root / "images" / "carried_images.json"
        self.source = root / "source"
        self.verified = root / "verified.json"
        self.git = FakeGit()
        (self.role / "defaults").mkdir(parents=True)
        (self.role / "vars").mkdir(parents=True)
        self.owner.parent.mkdir(parents=True)
        (self.role / "defaults" / "main.yml").write_text(DEFAULTS_TEXT, encoding="utf-8")
        (self.role / "vars" / "main.yml").write_text(VARS_TEXT, encoding="utf-8")
        self.owner.write_text(OWNER_TEXT, encoding="utf-8")
        self.carried.parent.mkdir(parents=True)
        self.carried.write_text(CARRIED_TEXT, encoding="utf-8")
        for name in PIN_FILES:
            copy = self.role / "files" / "ghost-platform" / name
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(OLD_COPY)
        self.set_result(attestation())

    def set_result(self, result: object) -> None:
        """Write a verify output to the verified file."""
        self.verified.write_text(json.dumps(result), encoding="utf-8")

    def tree(self) -> dict[str, bytes]:
        """Return every file the carry may write: the owner values and the whole role."""
        files = {f"owner/{name}": content for name, content in snapshot(self.owner.parent).items()}
        files.update({f"carried/{name}": content for name, content in snapshot(self.carried.parent).items()})
        for relative, content in snapshot(self.role).items():
            files[f"role/{relative}"] = content
        return files

    def run(self, *, write: bool = True) -> list[str]:
        """Run the carry on this fixture."""
        return tool.carry(
            self.role, self.owner, self.carried, DIGEST, self.verified, self.source, write=write
        )


class CarryTests(unittest.TestCase):
    """Each refusal, the write, and the no-change case, on a temporary fixture."""

    def setUp(self) -> None:
        """Make a fixture in a temporary directory; git answers from the fake commit."""
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.fixture = Fixture(Path(self._temp.name))
        use_git(self, self.fixture.git)

    def assert_refused(self, reason: str) -> None:
        """Assert the carry refuses with this reason, and that no file changed."""
        before = self.fixture.tree()
        with self.assertRaises(tool.RefusedError) as caught:
            self.fixture.run(write=True)
        self.assertEqual(reason, caught.exception.reason)
        self.assertEqual(before, self.fixture.tree())

    # Refusals of the digest and of the verify file.

    def test_refuses_a_digest_that_is_not_sha256_hex(self) -> None:
        """The digest argument must be sha256: and 64 lower-case hex digits."""
        with self.assertRaises(tool.RefusedError) as caught:
            tool.carry(
                self.fixture.role,
                self.fixture.owner,
                self.fixture.carried,
                "sha256:XYZ",
                self.fixture.verified,
                self.fixture.source,
                write=True,
            )
        self.assertEqual("digest_malformed", caught.exception.reason)

    def test_refuses_a_verify_file_that_is_missing(self) -> None:
        """No verify output means no attestation to read."""
        self.fixture.verified.unlink()
        self.assert_refused("verified_missing")

    def test_refuses_a_verify_file_that_is_a_link(self) -> None:
        """A verify output that is a symbolic link is refused, not followed."""
        target = self.fixture.root / "elsewhere.json"
        target.write_text(json.dumps(attestation()), encoding="utf-8")
        self.fixture.verified.unlink()
        os.symlink(target, self.fixture.verified)
        self.assert_refused("verified_symlink")

    def test_refuses_a_verify_file_over_the_size_limit(self) -> None:
        """A verify output over the size limit is refused before it is parsed."""
        with mock.patch.object(tool, "MAX_VERIFIED", 10):
            self.assert_refused("verified_too_large")

    def test_refuses_verify_output_that_is_not_json(self) -> None:
        """Output that is not JSON is not an attestation."""
        self.fixture.verified.write_text("not json", encoding="utf-8")
        self.assert_refused("verified_not_json")

    def test_refuses_several_verified_results(self) -> None:
        """Exactly one verified result is expected; two are refused.

        Zero results is the same guard, but a test of zero would index an empty list when the guard
        is removed, which is a crash rather than a refusal, so only the two-result case is tested.
        """
        self.fixture.set_result(attestation() + attestation())
        self.assert_refused("verified_result_count")

    # Refusals of the attestation's fields. Each reads the field the broker check reads.

    def test_refuses_two_subjects(self) -> None:
        """Exactly one subject is expected."""
        self.fixture.set_result(attestation(subjects=[subject_entry(), subject_entry()]))
        self.assert_refused("subject_count")

    def test_refuses_a_subject_that_is_not_the_image(self) -> None:
        """The subject name must be exactly the demo-gate image name."""
        self.fixture.set_result(attestation(subjects=[subject_entry(name="ghcr.io/other/gate")]))
        self.assert_refused("subject_name_differs")

    def test_refuses_a_subject_digest_with_another_key(self) -> None:
        """The subject digest has the one key sha256, and no other algorithm beside it."""
        digest = {"sha256": DIGEST_HEX, "sha512": "d" * 128}
        self.fixture.set_result(attestation(subjects=[subject_entry(digest=digest)]))
        self.assert_refused("subject_digest_shape")

    def test_refuses_a_subject_digest_that_is_not_the_pushed_one(self) -> None:
        """The subject digest must equal the digest the carry was asked to pin."""
        self.fixture.set_result(attestation(subjects=[subject_entry(digest={"sha256": OTHER_HEX})]))
        self.assert_refused("subject_digest_differs")

    def test_refuses_another_signer(self) -> None:
        """The signer must be the demo-gate image workflow on main."""
        other = tool.SIGNER_URI.replace("demo-gate-image", "other-workflow")
        self.fixture.set_result(attestation(cert=certificate(buildSignerURI=other)))
        self.assert_refused("signer_differs")

    def test_refuses_another_source_repository(self) -> None:
        """The source repository must be ghost-platform."""
        self.fixture.set_result(
            attestation(cert=certificate(sourceRepositoryURI="https://github.com/x/fork"))
        )
        self.assert_refused("source_repo_differs")

    def test_refuses_another_source_ref(self) -> None:
        """The source ref must be main, not a tag or a branch."""
        self.fixture.set_result(
            attestation(cert=certificate(sourceRepositoryRef="refs/heads/feature"))
        )
        self.assert_refused("source_ref_differs")

    def test_refuses_a_source_commit_that_is_not_40_lower_case_hex(self) -> None:
        """The source commit must be a full lower-case commit id."""
        self.fixture.set_result(
            attestation(cert=certificate(sourceRepositoryDigest=COMMIT.upper()))
        )
        self.assert_refused("source_commit_malformed")

    def test_refuses_a_runner_that_is_not_github_hosted(self) -> None:
        """The build must run on a GitHub-hosted runner."""
        self.fixture.set_result(attestation(cert=certificate(runnerEnvironment="self-hosted")))
        self.assert_refused("runner_differs")

    def test_refuses_a_build_trigger_that_is_not_push_or_dispatch(self) -> None:
        """Only a push or a manual dispatch may publish the image; a pull request may not."""
        self.fixture.set_result(attestation(cert=certificate(buildTrigger="pull_request")))
        self.assert_refused("trigger_differs")

    def test_a_manual_dispatch_is_accepted(self) -> None:
        """A manual dispatch of the image workflow from main is one of the two accepted triggers."""
        self.fixture.set_result(attestation(cert=certificate(buildTrigger="workflow_dispatch")))
        self.assertTrue(self.fixture.run(write=False)[0].startswith("carry=CHECKED"))

    def test_a_field_the_result_lacks_is_refused(self) -> None:
        """A result with no verification object is malformed, not a pass."""
        self.fixture.set_result([{"notVerification": {}}])
        self.assert_refused("result_malformed")

    # Refusals of the commit and the pinned files at it.

    def test_refuses_a_commit_that_is_not_in_the_repository(self) -> None:
        """The attested commit must be a commit the clone holds."""
        self.fixture.git.commits = set()
        self.assert_refused("source_commit_absent")

    def test_refuses_a_pinned_file_that_is_absent_at_the_commit(self) -> None:
        """A pinned path with no entry at the commit means its bytes are not established."""
        del self.fixture.git.files[PATH_A]
        self.assert_refused("source_file_missing")

    def test_refuses_a_pinned_entry_that_is_not_a_regular_file(self) -> None:
        """A link (mode 120000) or a submodule (mode 160000) at a pinned path is refused."""
        self.fixture.git.modes[PATH_A] = ("120000", "blob")
        self.assert_refused("source_file_not_regular")
        self.fixture.git.modes[PATH_A] = ("160000", "commit")
        self.assert_refused("source_file_not_regular")

    def test_refuses_a_pinned_file_over_the_size_limit(self) -> None:
        """A committed file over the size limit is refused."""
        with mock.patch.object(tool, "MAX_SOURCE_FILE", 4):
            self.assert_refused("source_file_too_large")

    # Refusals of the owner values.

    def test_refuses_an_owner_values_file_that_is_missing(self) -> None:
        """The owner values file must exist; the tool does not create it."""
        self.fixture.owner.unlink()
        self.assert_refused("owner_vars_missing")

    def test_refuses_an_owner_values_file_that_is_a_link(self) -> None:
        """A link to the owner values is refused, not written through."""
        target = self.fixture.root / "other.yml"
        target.write_text(OWNER_TEXT, encoding="utf-8")
        self.fixture.owner.unlink()
        os.symlink(target, self.fixture.owner)
        self.assert_refused("owner_vars_symlink")

    def test_refuses_an_owner_values_file_that_cannot_be_read(self) -> None:
        """Owner values the tool cannot read are refused, not treated as empty."""
        before = self.fixture.tree()
        original = pathlib.Path.read_bytes

        def unreadable(path: Path) -> bytes:
            if path.name == "demo1.yml":
                raise PermissionError
            return original(path)

        with mock.patch.object(Path, "read_bytes", new=unreadable):
            with self.assertRaises(tool.RefusedError) as caught:
                self.fixture.run(write=True)
        self.assertEqual("owner_vars_unreadable", caught.exception.reason)
        self.assertEqual(before, self.fixture.tree())

    def test_refuses_an_owner_values_file_that_is_not_utf8(self) -> None:
        """Owner values that are not UTF-8 text are refused."""
        self.fixture.owner.write_bytes(b"\xff\xfe\n")
        self.assert_refused("owner_vars_not_utf8")

    def test_refuses_an_owner_values_file_without_a_final_newline(self) -> None:
        """A file with no final newline would change its last line when a line is added."""
        self.fixture.owner.write_text(OWNER_TEXT.rstrip("\n"), encoding="utf-8")
        self.assert_refused("owner_vars_no_final_newline")

    def test_refuses_a_repeated_digest_key(self) -> None:
        """Two digest lines would be two answers; the tool refuses rather than choose."""
        line = f"demo1_gate_image_digest: 'sha256:{OTHER_HEX}'\n"
        self.fixture.owner.write_text(OWNER_TEXT + line + line, encoding="utf-8")
        self.assert_refused("owner_vars_digest_repeated")

    def test_refuses_a_digest_line_of_another_shape(self) -> None:
        """A digest line the tool does not expect, such as an unquoted number, is refused."""
        self.fixture.owner.write_text(
            OWNER_TEXT + "demo1_gate_image_digest: 42\n", encoding="utf-8"
        )
        self.assert_refused("owner_vars_digest_shape")

    def test_refuses_a_digest_key_in_an_odd_spelling(self) -> None:
        """A quoted key, a space before the colon, or an indented key is refused, not doubled."""
        shapes = [
            '"demo1_gate_image_digest": \'sha256:' + OTHER_HEX + "'\n",
            "demo1_gate_image_digest : ''\n",
            "nested:\n  demo1_gate_image_digest: ''\n",
        ]
        for shape in shapes:
            with self.subTest(shape=shape):
                self.fixture.owner.write_text(OWNER_TEXT + shape, encoding="utf-8")
                self.assert_refused("owner_vars_key_odd_shape")

    def test_a_comment_that_names_the_key_is_kept(self) -> None:
        """A comment line naming the key is not a key: the carry writes its one line beside it."""
        self.fixture.owner.write_text(
            OWNER_TEXT + "# demo1_gate_image_digest is written by the carry\n", encoding="utf-8"
        )
        self.assertTrue(self.fixture.run(write=True)[0].startswith("carry=WRITTEN"))

    def test_refuses_a_document_end_marker(self) -> None:
        """A YAML document end marker would put the digest line after the document."""
        self.fixture.owner.write_text(OWNER_TEXT + "...\n", encoding="utf-8")
        self.assert_refused("owner_vars_document_end")

    def test_refuses_a_second_document_start(self) -> None:
        """A second document start after the first line is refused."""
        self.fixture.owner.write_text(OWNER_TEXT + "---\n", encoding="utf-8")
        self.assert_refused("owner_vars_second_document")

    # Refusals of the role's vars file and its copies.

    def test_refuses_a_vars_file_whose_source_line_is_another_shape(self) -> None:
        """The source commit line must be the one the role reads, with 40 hex digits."""
        path = self.fixture.role / "vars" / "main.yml"
        path.write_text(VARS_TEXT.replace("1" * 40, "2" * 39), encoding="utf-8")
        self.assert_refused("vars_source_shape")

    def test_refuses_a_vars_file_where_a_pinned_path_is_not_listed_once(self) -> None:
        """Each pinned path must appear exactly once in the vars file."""
        path = self.fixture.role / "vars" / "main.yml"
        path.write_text(
            VARS_TEXT + "  - path: demo-host/provision/demo_gate.py\n", encoding="utf-8"
        )
        self.assert_refused("vars_path_shape")

    def test_refuses_a_vars_file_whose_hash_line_is_another_shape(self) -> None:
        """A pinned path's hash line must be the one the role reads, with 64 hex digits."""
        path = self.fixture.role / "vars" / "main.yml"
        path.write_text(
            VARS_TEXT.replace(f"    sha256: {OLD_HEX}", "    sha256: x", 1), encoding="utf-8"
        )
        self.assert_refused("vars_hash_shape")

    def test_refuses_a_path_that_resolves_outside_its_root(self) -> None:
        """A relative path that climbs out of its root is refused even when it is not a link."""
        with self.assertRaises(tool.RefusedError) as caught:
            tool.safe_path(self.fixture.root / "role", "../owner_vars/demo1.yml", "x_symlink")
        self.assertEqual("path_outside_root", caught.exception.reason)

    def test_refuses_a_vendored_copy_that_is_a_link(self) -> None:
        """A vendored copy that is a link is refused, not overwritten through the link."""
        copy = self.fixture.role / "files" / "ghost-platform" / PATH_A
        target = self.fixture.root / "elsewhere.py"
        target.write_bytes(OLD_COPY)
        copy.unlink()
        os.symlink(target, copy)
        self.assert_refused("copy_symlink")

    # The write: order, rollback, and the unchanged case.

    def test_check_reads_everything_and_writes_nothing(self) -> None:
        """A dry run names the values and changes no file."""
        before = self.fixture.tree()
        lines = self.fixture.run(write=False)
        self.assertTrue(lines[0].startswith("carry=CHECKED"))
        self.assertIn(COMMIT, lines[0])
        self.assertEqual(before, self.fixture.tree())

    def test_the_carried_list_gains_the_new_demo_gate_digest_and_keeps_every_other_byte(self) -> None:
        """Only the demo-gate digest in the carried list changes; the rest of the file is kept."""
        before = self.fixture.carried.read_text(encoding="utf-8")
        self.fixture.run(write=True)
        after = self.fixture.carried.read_text(encoding="utf-8")
        self.assertEqual(DIGEST_HEX, listed_demo_gate_digest(self.fixture.carried))
        self.assertEqual(before.replace(OLD_HEX, DIGEST_HEX), after)

    def test_refuses_a_carried_list_with_no_demo_gate_digest_line(self) -> None:
        """A carried list whose demo-gate entry has no digest line in the known shape is refused."""
        self.fixture.carried.write_text(
            CARRIED_TEXT.replace(f'"sha256:{OLD_HEX}"', '"sha256:XYZ"'), encoding="utf-8"
        )
        self.assert_refused("carried_digest_shape")

    def test_write_changes_exactly_the_owner_values_the_vars_and_the_three_copies(self) -> None:
        """Write mode changes four files and no other; the defaults file is kept byte for byte."""
        before = self.fixture.tree()
        lines = self.fixture.run(write=True)
        self.assertTrue(lines[0].startswith("carry=WRITTEN"))
        after = self.fixture.tree()
        changed = {name for name in before if before[name] != after[name]}
        self.assertEqual(
            {
                "owner/demo1.yml",
                "carried/carried_images.json",
                "role/vars/main.yml",
                *(f"role/files/ghost-platform/{name}" for name in PIN_FILES),
            },
            changed,
        )
        self.assertEqual(DEFAULTS_TEXT.encode("utf-8"), after["role/defaults/main.yml"])

    def test_the_copies_are_the_committed_bytes(self) -> None:
        """Each vendored copy holds exactly the bytes the commit holds for its path."""
        self.fixture.run(write=True)
        for name, content in PIN_FILES.items():
            copy = self.fixture.role / "files" / "ghost-platform" / name
            self.assertEqual(content, copy.read_bytes())

    def test_the_owner_values_gain_one_digest_line_and_keep_every_other_line(self) -> None:
        """The digest line is added at the end; no other line of the owner values changes."""
        self.fixture.run(write=True)
        lines = self.fixture.owner.read_text(encoding="utf-8").split("\n")
        self.assertEqual(
            OWNER_TEXT.split("\n")[:-1] + [DIGEST_LINE],
            lines[:-1],
        )

    def test_a_second_run_with_the_same_values_is_unchanged(self) -> None:
        """Pins that already name this image and these files: exit clean and write nothing."""
        self.fixture.run(write=True)
        before = self.fixture.tree()
        lines = self.fixture.run(write=True)
        self.assertTrue(lines[0].startswith("carry=UNCHANGED"))
        self.assertEqual(before, self.fixture.tree())

    def test_a_failed_later_rename_puts_the_earlier_files_back(self) -> None:
        """If the second file cannot be written, the first is restored, and the reason says so."""
        before = self.fixture.tree()
        flaky = Flaky(fail_on={2})
        with mock.patch.object(tool, "replace_file", new=flaky):
            with self.assertRaises(tool.RefusedError) as caught:
                self.fixture.run(write=True)
        self.assertEqual("write_failed", caught.exception.reason)
        self.assertEqual(before, self.fixture.tree())

    def test_a_failed_rollback_goes_on_past_a_file_it_cannot_put_back(self) -> None:
        """Two files written and the first restore fails: the second is still put back."""
        owner_before = self.fixture.owner.read_bytes()
        flaky = Flaky(fail_on={3, 4})
        with mock.patch.object(tool, "replace_file", new=flaky):
            with self.assertRaises(tool.RefusedError) as caught:
                self.fixture.run(write=True)
        self.assertEqual("rollback_failed", caught.exception.reason)
        self.assertEqual(owner_before, self.fixture.owner.read_bytes())
        self.assertEqual(5, flaky.calls)

    def test_a_failed_rollback_is_a_refusal_and_a_non_zero_exit_not_a_traceback(self) -> None:
        """If a file cannot be put back, the command prints the reason and exits 1."""
        out = io.StringIO()
        flaky = Flaky(fail_on={2, 3})
        with mock.patch.object(tool, "replace_file", new=flaky):
            with contextlib.redirect_stdout(out):
                status = tool.main(self.arguments())
        self.assertEqual(1, status)
        self.assertEqual("carry=REFUSED reason=rollback_failed\n", out.getvalue())

    def test_an_unexpected_io_error_is_a_refusal_and_a_non_zero_exit(self) -> None:
        """An I/O error the checks did not name is still a clean refusal, not a traceback."""
        out = io.StringIO()
        with mock.patch.object(tool, "carry", side_effect=OSError):
            with contextlib.redirect_stdout(out):
                status = tool.main(self.arguments())
        self.assertEqual(1, status)
        self.assertEqual("carry=REFUSED reason=io_error\n", out.getvalue())

    def arguments(self, *extra: str) -> list[str]:
        """Return the command line that runs this fixture, with any extra arguments."""
        return [
            "--digest",
            DIGEST,
            "--verified",
            str(self.fixture.verified),
            "--source-root",
            str(self.fixture.source),
            "--role-dir",
            str(self.fixture.role),
            "--owner-vars",
            str(self.fixture.owner),
            "--write",
            *extra,
        ]


class ScratchRoleTests(unittest.TestCase):
    """Carry into scratch copies of the real role and owner values; assert what the role asserts.

    The real owner values may already hold a digest line from an earlier carry, and the real vars
    and copies may hold other values; every assertion below holds in either state.
    """

    def setUp(self) -> None:
        """Copy the real role and owner values into a temporary directory, with fake git."""
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        root = Path(self._temp.name)
        self.role = root / "roles" / "demo1_gate"
        self.owner = root / "owner_vars" / "demo1.yml"
        self.source = root / "source"
        shutil.copytree(REAL_ROLE, self.role)
        self.owner.parent.mkdir(parents=True)
        shutil.copy(REAL_OWNER, self.owner)
        self.carried = root / "images" / "carried_images.json"
        self.carried.parent.mkdir(parents=True)
        shutil.copy(REAL_CARRIED, self.carried)
        self.verified = root / "verified.json"
        self.verified.write_text(json.dumps(attestation()), encoding="utf-8")
        use_git(self, FakeGit())
        self.original_defaults = (self.role / "defaults" / "main.yml").read_bytes()

    def carry_and_check(self) -> None:
        """Carry the scratch copies and assert what the role's unit test asserts."""
        before = self.owner.read_text(encoding="utf-8").split("\n")
        tool.carry(
            self.role, self.owner, self.carried, DIGEST, self.verified, self.source, write=True
        )
        vars_text = (self.role / "vars" / "main.yml").read_text(encoding="utf-8")
        self.assertIn(f"demo1_gate_source_sha: {COMMIT}", vars_text)
        carried = sorted(
            str(path.relative_to(self.role / "files" / "ghost-platform"))
            for path in (self.role / "files" / "ghost-platform").rglob("*")
            if path.is_file()
        )
        self.assertEqual(sorted(PIN_FILES), carried)
        for name, content in PIN_FILES.items():
            copy = (self.role / "files" / "ghost-platform" / name).read_bytes()
            self.assertEqual(content, copy)
            self.assertIn(f"    sha256: {hashlib.sha256(content).hexdigest()}", vars_text)
        self.assertEqual(self.original_defaults, (self.role / "defaults" / "main.yml").read_bytes())
        new_lines = self.owner.read_text(encoding="utf-8").split("\n")
        self.assertEqual(without_digest_lines(before), without_digest_lines(new_lines))
        self.assertEqual([DIGEST_LINE], [line for line in new_lines if line.startswith(DIGEST_KEY)])
        self.assertEqual(DIGEST_HEX, listed_demo_gate_digest(self.carried))

    def test_the_scratch_carry_satisfies_the_role_unit_assertions(self) -> None:
        """The copies match their pins, no other file is carried, and defaults and owner hold."""
        self.carry_and_check()

    def test_an_older_digest_line_is_replaced_and_the_assertions_hold(self) -> None:
        """A copy that already holds an older digest line gets it replaced, not doubled."""
        lines = without_digest_lines(self.owner.read_text(encoding="utf-8").split("\n"))
        older = f"{DIGEST_KEY} 'sha256:{OTHER_HEX}'\n"
        self.owner.write_text("\n".join(lines) + older, encoding="utf-8")
        self.carry_and_check()


class MainTests(unittest.TestCase):
    """The command line: a refusal prints its reason and exits 1; a usage error exits 2."""

    def test_a_refusal_prints_only_the_reason_code(self) -> None:
        """A refusal prints one line naming the reason, and nothing from the inputs."""
        with tempfile.TemporaryDirectory() as temp:
            fixture = Fixture(Path(temp))
            fixture.set_result([])
            use_git(self, fixture.git)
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
                        "--owner-vars",
                        str(fixture.owner),
                    ]
                )
            self.assertEqual(1, status)
            self.assertEqual("carry=REFUSED reason=verified_result_count\n", out.getvalue())

    def test_an_unknown_argument_is_a_usage_error_that_echoes_nothing(self) -> None:
        """An unknown argument exits 2 and prints only the usage reason, never the value."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = tool.main(["--no-such-flag", "secret-looking-value"])
        self.assertEqual(2, status)
        self.assertEqual("carry=REFUSED reason=usage_error\n", out.getvalue())


def git_answer(stdout: bytes, returncode: int = 0) -> subprocess.CompletedProcess[bytes]:
    """Return a git run's result with this standard output, as subprocess would give it."""
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=b"")


class GitCallTests(unittest.TestCase):
    """The tool's own git calls, with git replaced: a run that fails or answers oddly is refused."""

    def test_refuses_when_git_cannot_be_started_or_times_out(self) -> None:
        """A git that cannot be started, or does not finish in time, is refused."""
        for error in (OSError(), subprocess.TimeoutExpired(cmd="git", timeout=1)):
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(subprocess, "run", side_effect=error):
                    with self.assertRaises(tool.RefusedError) as caught:
                        tool.git_entry(Path("."), COMMIT, PATH_A)
                self.assertEqual("source_git_unreadable", caught.exception.reason)

    def test_refuses_when_git_exits_non_zero(self) -> None:
        """A checkout git cannot read is refused: an entry, a blob and the commit check."""
        with mock.patch.object(subprocess, "run", return_value=git_answer(b"", 128)):
            with self.assertRaises(tool.RefusedError) as caught:
                tool.git_entry(Path("."), COMMIT, PATH_A)
            self.assertEqual("source_git_unreadable", caught.exception.reason)
            with self.assertRaises(tool.RefusedError) as caught:
                tool.git_commit_exists(Path("."), COMMIT)
            self.assertEqual("source_git_unreadable", caught.exception.reason)

    def test_refuses_an_answer_with_two_entries(self) -> None:
        """Git must answer with at most one entry for one path; two are an unexpected shape."""
        entry = f"100644 blob {'e' * 40}\t{PATH_A}\0".encode()
        with mock.patch.object(subprocess, "run", return_value=git_answer(entry + entry)):
            with self.assertRaises(tool.RefusedError) as caught:
                tool.git_entry(Path("."), COMMIT, PATH_A)
        self.assertEqual("source_git_unreadable", caught.exception.reason)

    def test_refuses_an_entry_for_another_path(self) -> None:
        """An entry whose path is not the one asked for is an unexpected shape."""
        entry = f"100644 blob {'e' * 40}\tdemo-host/other.py\0".encode()
        with mock.patch.object(subprocess, "run", return_value=git_answer(entry)):
            with self.assertRaises(tool.RefusedError) as caught:
                tool.git_entry(Path("."), COMMIT, PATH_A)
        self.assertEqual("source_git_unreadable", caught.exception.reason)


@unittest.skipUnless(
    shutil.which("git") is not None and os.path.exists(tool.GIT),
    "git is not on the path, so the real-repository tests cannot run",
)
class RealGitTests(unittest.TestCase):
    """The tool's git functions against a real repository made in a temporary directory.

    Every git call here runs with an environment that reads no machine configuration, and the
    only repository it touches is the one this test makes in its own temporary directory.
    """

    def setUp(self) -> None:
        """Make a repository with one committed file, then change that file in the working tree."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name) / "home"
        home.mkdir()
        self.repo = Path(temp.name) / "repo"
        self.repo.mkdir()
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(home),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        }
        self.enterContext(mock.patch.object(tool, "GIT_ENVIRONMENT", self.env))
        self.git("init", "-q")
        (self.repo / "pinned.py").write_bytes(b"committed bytes\n")
        self.git("add", "pinned.py")
        self.git("commit", "-q", "-m", "fixture")
        self.commit = self.git("rev-parse", "HEAD").stdout.decode("ascii").strip()
        (self.repo / "pinned.py").write_bytes(b"edited in the working tree\n")

    def git(self, *args: str) -> subprocess.CompletedProcess[bytes]:
        """Run git on the fixture repository with the fixture environment."""
        return subprocess.run(  # noqa: S603 - fixed argv, a repository this test made itself
            [tool.GIT, "-C", str(self.repo), *args],
            env=self.env,
            capture_output=True,
            check=True,
        )

    def test_the_blob_is_the_committed_bytes_not_the_working_file(self) -> None:
        """The bytes come from the commit: the edit in the working tree is not read."""
        self.assertEqual(b"committed bytes\n", tool.git_blob(self.repo, self.commit, "pinned.py"))

    def test_a_committed_file_is_a_regular_file(self) -> None:
        """The entry reports a regular blob, which the carry accepts."""
        self.assertEqual(("100644", "blob"), tool.git_entry(self.repo, self.commit, "pinned.py"))

    def test_a_path_absent_at_the_commit_has_no_entry(self) -> None:
        """A path the commit does not hold has no entry, not an error."""
        self.assertIsNone(tool.git_entry(self.repo, self.commit, "absent.py"))

    def test_a_commit_the_repository_lacks_is_not_present(self) -> None:
        """A well-formed commit id the repository does not hold is reported as absent."""
        self.assertTrue(tool.git_commit_exists(self.repo, self.commit))
        self.assertFalse(tool.git_commit_exists(self.repo, "1" * 40))
