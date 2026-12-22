"""Tests for carry_demo_gate.py: each refusal names its own mechanism, and a good fixture passes.

Every refusal has a test that changes one thing in an otherwise good fixture and asserts the reason
code for that thing, and that no file changed. The tests build all their inputs in a temporary
directory; the one test that reads the real role and owner values copies them there first.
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
PIN_FILES = {
    "demo-host/provision/demo_gate.py": b"gate program bytes\n",
    "demo-host/provision/branchleft-demo-gate.service": b"unit bytes\n",
    "demo-host/provision/branchleft-demo-gate.tmpfiles": b"tmpfiles bytes\n",
}
OLD_COPY = b"an earlier copy\n"
OWNER_TEXT = "# owner values\nhost_tls_identity_peer_cert: ''\n"
DEFAULTS_TEXT = "---\ndemo1_gate_image_digest: ''\n"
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


class Fixture:
    """A temporary role, owner values, source checkout and verify output, all good to start."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.role = root / "role"
        self.owner = root / "owner_vars" / "demo1.yml"
        self.source = root / "source"
        self.verified = root / "verified.json"
        (self.role / "defaults").mkdir(parents=True)
        (self.role / "vars").mkdir(parents=True)
        self.owner.parent.mkdir(parents=True)
        (self.role / "defaults" / "main.yml").write_text(DEFAULTS_TEXT, encoding="utf-8")
        (self.role / "vars" / "main.yml").write_text(VARS_TEXT, encoding="utf-8")
        self.owner.write_text(OWNER_TEXT, encoding="utf-8")
        for name in PIN_FILES:
            copy = self.role / "files" / "ghost-platform" / name
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(OLD_COPY)
            source = self.source / name
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_bytes(PIN_FILES[name])
        self.set_result(attestation())

    def set_result(self, result: object) -> None:
        """Write a verify output to the verified file."""
        self.verified.write_text(json.dumps(result), encoding="utf-8")

    def tree(self) -> dict[str, bytes]:
        """Return every file the carry may write: the owner values and the whole role."""
        files = {f"owner/{name}": content for name, content in snapshot(self.owner.parent).items()}
        for relative, content in snapshot(self.role).items():
            files[f"role/{relative}"] = content
        return files

    def run(self, *, write: bool = True) -> list[str]:
        """Run the carry on this fixture."""
        return tool.carry(self.role, self.owner, DIGEST, self.verified, self.source, write=write)


class CarryTests(unittest.TestCase):
    """Each refusal, the write, and the no-change case, on a temporary fixture."""

    def setUp(self) -> None:
        """Make a fixture in a temporary directory; the checkout reads as the attested commit."""
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.fixture = Fixture(Path(self._temp.name))
        self.real_git_head = tool.git_head
        head = mock.patch.object(tool, "git_head", return_value=COMMIT)
        head.start()
        self.addCleanup(head.stop)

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

    # Refusals of the checkout.

    def test_refuses_a_checkout_at_another_commit(self) -> None:
        """The checkout's HEAD must be the attested source commit."""
        with mock.patch.object(tool, "git_head", return_value="d" * 40):
            self.assert_refused("source_head_differs")

    def test_refuses_when_git_cannot_be_run(self) -> None:
        """If git cannot be run on the checkout, nothing is established."""
        with mock.patch.object(subprocess, "run", side_effect=OSError):
            with self.assertRaises(tool.RefusedError) as caught:
                self.real_git_head(self.fixture.source)
        self.assertEqual("source_head_unreadable", caught.exception.reason)

    def test_refuses_when_git_exits_non_zero(self) -> None:
        """A checkout git cannot read is refused."""
        failed = subprocess.CompletedProcess(args=[], returncode=128, stdout="", stderr="")
        with mock.patch.object(subprocess, "run", return_value=failed):
            with self.assertRaises(tool.RefusedError) as caught:
                self.real_git_head(self.fixture.source)
        self.assertEqual("source_head_unreadable", caught.exception.reason)

    # Refusals of the source files.

    def test_refuses_a_pinned_source_file_that_is_missing(self) -> None:
        """A pinned file that is not in the checkout means its hash is not established."""
        (self.fixture.source / "demo-host/provision/demo_gate.py").unlink()
        self.assert_refused("source_file_missing")

    def test_refuses_a_pinned_source_file_below_a_linked_directory(self) -> None:
        """A link at any part below the checkout is refused, not only at the file itself."""
        real = self.fixture.root / "real-provision"
        real.mkdir()
        for name in PIN_FILES:
            (real / Path(name).name).write_bytes(PIN_FILES[name])
        shutil.rmtree(self.fixture.source / "demo-host" / "provision")
        os.symlink(real, self.fixture.source / "demo-host" / "provision")
        self.assert_refused("source_file_symlink")

    def test_refuses_a_pinned_source_file_over_the_size_limit(self) -> None:
        """A source file over the size limit is refused."""
        with mock.patch.object(tool, "MAX_SOURCE_FILE", 4):
            self.assert_refused("source_file_too_large")

    def test_refuses_a_pinned_source_file_that_cannot_be_read(self) -> None:
        """A source file the tool cannot read is refused, not skipped."""
        original = pathlib.Path.read_bytes

        def unreadable(path: Path) -> bytes:
            if path.name == "demo_gate.py" and "source" in path.parts:
                raise PermissionError
            return original(path)

        with mock.patch.object(Path, "read_bytes", new=unreadable):
            self.assert_refused("source_file_unreadable")

    def test_refuses_a_path_that_resolves_outside_its_root(self) -> None:
        """A relative path that climbs out of its root is refused even when it is not a link."""
        with self.assertRaises(tool.RefusedError) as caught:
            tool.safe_path(self.fixture.root / "role", "../owner_vars/demo1.yml", "x_symlink")
        self.assertEqual("path_outside_root", caught.exception.reason)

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

    def test_refuses_a_vendored_copy_that_is_a_link(self) -> None:
        """A vendored copy that is a link is refused, not overwritten through the link."""
        copy = self.fixture.role / "files" / "ghost-platform" / "demo-host/provision/demo_gate.py"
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
                "role/vars/main.yml",
                *(f"role/files/ghost-platform/{name}" for name in PIN_FILES),
            },
            changed,
        )
        self.assertEqual(DEFAULTS_TEXT.encode("utf-8"), after["role/defaults/main.yml"])

    def test_the_owner_values_gain_one_digest_line_and_keep_every_other_line(self) -> None:
        """The digest line is added at the end; no other line of the owner values changes."""
        self.fixture.run(write=True)
        lines = self.fixture.owner.read_text(encoding="utf-8").split("\n")
        self.assertEqual(
            OWNER_TEXT.split("\n")[:-1] + [f"demo1_gate_image_digest: 'sha256:{DIGEST_HEX}'"],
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
    """Carry into scratch copies of the real role and owner values; assert what the role asserts."""

    def setUp(self) -> None:
        """Copy the real role and owner values into a temporary directory, with made-up sources."""
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        root = Path(self._temp.name)
        self.role = root / "roles" / "demo1_gate"
        self.owner = root / "owner_vars" / "demo1.yml"
        self.source = root / "source"
        shutil.copytree(REAL_ROLE, self.role)
        self.owner.parent.mkdir(parents=True)
        shutil.copy(REAL_OWNER, self.owner)
        for name, content in PIN_FILES.items():
            (self.source / name).parent.mkdir(parents=True, exist_ok=True)
            (self.source / name).write_bytes(content)
        self.verified = root / "verified.json"
        self.verified.write_text(json.dumps(attestation()), encoding="utf-8")
        head = mock.patch.object(tool, "git_head", return_value=COMMIT)
        head.start()
        self.addCleanup(head.stop)
        self.original_defaults = (self.role / "defaults" / "main.yml").read_bytes()
        self.original_owner = self.owner.read_bytes()

    def test_the_scratch_carry_satisfies_the_role_unit_assertions(self) -> None:
        """The copies match their pins, no other file is carried, and defaults and owner hold."""
        tool.carry(self.role, self.owner, DIGEST, self.verified, self.source, write=True)
        vars_text = (self.role / "vars" / "main.yml").read_text(encoding="utf-8")
        self.assertIn(f"demo1_gate_source_sha: {COMMIT}", vars_text)
        carried = sorted(
            str(path.relative_to(self.role / "files" / "ghost-platform"))
            for path in (self.role / "files" / "ghost-platform").rglob("*")
            if path.is_file()
        )
        self.assertEqual(sorted(PIN_FILES), carried)
        for name in PIN_FILES:
            digest = hashlib.sha256((self.role / "files" / "ghost-platform" / name).read_bytes())
            self.assertIn(f"    sha256: {digest.hexdigest()}", vars_text)
            self.assertEqual(PIN_FILES[name], (self.source / name).read_bytes())
        self.assertEqual(self.original_defaults, (self.role / "defaults" / "main.yml").read_bytes())
        new_lines = self.owner.read_text(encoding="utf-8").split("\n")
        old_lines = self.original_owner.decode("utf-8").split("\n")
        without_digest = [
            line for line in new_lines if not line.startswith("demo1_gate_image_digest:")
        ]
        self.assertEqual(old_lines, without_digest)
        self.assertIn(f"demo1_gate_image_digest: 'sha256:{DIGEST_HEX}'", new_lines)


class MainTests(unittest.TestCase):
    """The command line: a refusal prints its reason and exits 1; a usage error exits 2."""

    def test_a_refusal_prints_only_the_reason_code(self) -> None:
        """A refusal prints one line naming the reason, and nothing from the inputs."""
        with tempfile.TemporaryDirectory() as temp:
            fixture = Fixture(Path(temp))
            fixture.set_result([])
            out = io.StringIO()
            with mock.patch.object(tool, "git_head", return_value=COMMIT):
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
