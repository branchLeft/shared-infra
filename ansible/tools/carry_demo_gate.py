#!/usr/bin/python3 -I
"""Carry one attested demo-gate image into the host's owner values and the demo1_gate role.

Run by a workflow in the same job that wrote the `gh attestation verify --format json` file it
reads, or by hand. It reads the fields of that file, which it does not verify itself: it refuses
unless the fields name the demo-gate image, the digest asked for, the image workflow on main and
the source commit.

It then reads the three pinned files from the repository's objects at that commit. Working files
are never read: a modified file in the checkout changes nothing. It refuses unless the commit is in
the repository and each pinned path is a regular file at that commit.

When every check has passed it writes four things that must agree: the image digest line in
owner_vars/demo1.yml; the source commit and three sha256 values in the role's vars/main.yml; and
the three pinned files, with the bytes read from the commit, under the role's
files/ghost-platform. It never touches the role's defaults/main.yml. Prints a verdict and a
reason code only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, NamedTuple, NoReturn

ANSIBLE_DIR: Final = Path(__file__).resolve().parents[1]
ROLE_DEFAULT: Final = ANSIBLE_DIR / "roles" / "demo1_gate"
OWNER_VARS_DEFAULT: Final = ANSIBLE_DIR / "owner_vars" / "demo1.yml"
GIT: Final = "/usr/bin/git"
GIT_TIMEOUT: Final = 60
# A test sets this to run git with a fixed environment; None runs git with this process's own.
GIT_ENVIRONMENT: Mapping[str, str] | None = None
IMAGE_NAME: Final = "ghcr.io/branchleft/demo-gate"
REPO_URI: Final = "https://github.com/branchLeft/ghost-platform"
SIGNER_URI: Final = f"{REPO_URI}/.github/workflows/demo-gate-image.yml@refs/heads/main"
SOURCE_REF: Final = "refs/heads/main"
# The image workflow publishes on a push to main and on a manual dispatch from main, and on no
# other trigger, so both are accepted and nothing else is.
BUILD_TRIGGERS: Final = frozenset({"push", "workflow_dispatch"})
DIGEST_ARGUMENT: Final = re.compile(r"sha256:[0-9a-f]{64}\Z")
COMMIT_PATTERN: Final = re.compile(r"[0-9a-f]{40}\Z")
OWNER_DIGEST_KEY: Final = "demo1_gate_image_digest:"
OWNER_DIGEST_WORD: Final = re.compile(r"(?<!\w)demo1_gate_image_digest(?!\w)")
OWNER_DIGEST_LINE: Final = re.compile(r"demo1_gate_image_digest: '(?:sha256:[0-9a-f]{64})?'\Z")
VARS_RELATIVE: Final = "vars/main.yml"
# The carried-images list the demo gate's digest must agree with (test_demo_images_listed).
# It sits beside the owner values: ansible/images/ next to ansible/owner_vars/.
CARRIED_RELATIVE: Final = ("images", "carried_images.json")
CARRIED_NAME: Final = "demo-gate"
VARS_SOURCE_KEY: Final = "demo1_gate_source_sha:"
VARS_SOURCE_LINE: Final = re.compile(r"demo1_gate_source_sha: [0-9a-f]{40}\Z")
VARS_HASH_LINE: Final = re.compile(r"    sha256: [0-9a-f]{64}\Z")
VENDORED_RELATIVE: Final = "files/ghost-platform"
# The three files the role pins, by path in the ghost-platform repository.
PINNED_FILES: Final = (
    "demo-host/provision/demo_gate.py",
    "demo-host/provision/branchleft-demo-gate.service",
    "demo-host/provision/branchleft-demo-gate.tmpfiles",
)
REGULAR_MODES: Final = frozenset({"100644", "100755"})
# One `git ls-tree -z` entry: mode, object type, object id, then the path.
TREE_ENTRY: Final = re.compile(
    r"(?P<mode>[0-7]{6}) (?P<kind>blob|tree|commit) [0-9a-f]{40}\t(?P<path>.+)\Z", re.DOTALL
)
MAX_VERIFIED: Final = 4 << 20
MAX_SOURCE_FILE: Final = 16 << 20
MAX_TEXT: Final = 1 << 20


class RefusedError(Exception):
    """A refusal with a reason code that holds no text from any input."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class UsageError(Exception):
    """The command line was not understood; holds no text from it."""


class Change(NamedTuple):
    """One file to write: its path, its bytes now (None if absent) and the bytes to write."""

    path: Path
    original: bytes | None
    new: bytes


class Parser(argparse.ArgumentParser):
    """An argument parser that never prints an argument it was given."""

    def error(self, message: str) -> NoReturn:
        """Refuse without showing the message, which may quote a mistyped value.

        Raises:
            UsageError: always.
        """
        raise UsageError


def as_object(value: object) -> dict[str, object]:
    """Return the value itself when it is a JSON object, and an empty one when it is not.

    The same object, not a copy, so a test's change reaches the result it was read from. A value
    that is not an object reads as having no fields; `field` is what refuses a missing field.
    """
    if isinstance(value, dict):
        return value
    return {}


def field(source: dict[str, object], key: str) -> object:
    """Return one field of a JSON object, or refuse the result as malformed.

    Raises:
        RefusedError: if the field is missing or null.
    """
    value = source.get(key)
    if value is None:
        raise RefusedError("result_malformed")
    return value


def check_attestation(raw: bytes, digest_hex: str) -> str:
    """Return the source commit the attestation names, once its fields say what is wanted.

    The field names are the ones check_broker_attestation.py reads from the same verify output.

    Raises:
        RefusedError: with the reason of the first check that fails.
    """
    results: object = None
    try:
        results = json.loads(raw)
    except ValueError as error:
        raise RefusedError("verified_not_json") from error
    if not isinstance(results, list) or len(results) != 1:
        raise RefusedError("verified_result_count")
    verification = as_object(field(as_object(results[0]), "verificationResult"))
    statement = as_object(field(verification, "statement"))
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise RefusedError("subject_count")
    subject = as_object(subjects[0])
    if subject.get("name") != IMAGE_NAME:
        raise RefusedError("subject_name_differs")
    digest = as_object(field(subject, "digest"))
    if set(digest) != {"sha256"}:
        raise RefusedError("subject_digest_shape")
    if digest["sha256"] != digest_hex:
        raise RefusedError("subject_digest_differs")
    signature = as_object(field(verification, "signature"))
    certificate = as_object(field(signature, "certificate"))
    if certificate.get("buildSignerURI") != SIGNER_URI:
        raise RefusedError("signer_differs")
    if certificate.get("sourceRepositoryURI") != REPO_URI:
        raise RefusedError("source_repo_differs")
    if certificate.get("sourceRepositoryRef") != SOURCE_REF:
        raise RefusedError("source_ref_differs")
    commit = certificate.get("sourceRepositoryDigest")
    if not isinstance(commit, str) or COMMIT_PATTERN.match(commit) is None:
        raise RefusedError("source_commit_malformed")
    if certificate.get("runnerEnvironment") != "github-hosted":
        raise RefusedError("runner_differs")
    if certificate.get("buildTrigger") not in BUILD_TRIGGERS:
        raise RefusedError("trigger_differs")
    return commit


def run_git(source_root: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    """Run git on a clone with a fixed argument list and return its result, unchecked.

    Raises:
        RefusedError: `source_git_unreadable` if git cannot be started or does not finish in time.
    """
    done: subprocess.CompletedProcess[bytes] = subprocess.CompletedProcess(
        args=[], returncode=0, stdout=b"", stderr=b""
    )
    try:
        # Fixed argv, no shell; the clone is the caller's own directory and the arguments are
        # built here from validated values.
        done = subprocess.run(  # noqa: S603
            [GIT, "-C", str(source_root), *args],
            capture_output=True,
            check=False,
            timeout=GIT_TIMEOUT,
            env=GIT_ENVIRONMENT,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RefusedError("source_git_unreadable") from error
    return done


def checked(done: subprocess.CompletedProcess[bytes]) -> bytes:
    """Return the standard output of a git run that succeeded.

    Raises:
        RefusedError: `source_git_unreadable` if git exited non-zero.
    """
    if done.returncode != 0:
        raise RefusedError("source_git_unreadable")
    return done.stdout


def git_commit_exists(source_root: Path, commit: str) -> bool:
    """Return whether the clone holds this commit; git exiting 1 means it does not.

    Raises:
        RefusedError: `source_git_unreadable` if git cannot read the clone.
    """
    done = run_git(source_root, ["rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}"])
    if done.returncode == 1:
        return False
    checked(done)
    return True


def parse_entry(text: str) -> tuple[str, str, str]:
    """Return the mode, object type and path of one tree entry, or blanks if it is not one."""
    found = TREE_ENTRY.match(text)
    if found is None:
        return ("", "", "")
    return found.group("mode"), found.group("kind"), found.group("path")


def git_entry(source_root: Path, commit: str, path: str) -> tuple[str, str] | None:
    """Return the mode and object type git records for a path at a commit, or None if absent.

    Raises:
        RefusedError: `source_git_unreadable` if git fails or its answer is not one entry for the
        path.
    """
    output = checked(run_git(source_root, ["ls-tree", "-z", commit, "--", path])).decode(
        "utf-8", "replace"
    )
    entries = [item for item in output.split("\0") if item]
    if not entries:
        return None
    mode, kind, name = parse_entry(entries[0])
    if len(entries) != 1 or name != path:
        raise RefusedError("source_git_unreadable")
    return mode, kind


def git_blob(source_root: Path, commit: str, path: str) -> bytes:
    """Return the bytes a path holds at a commit, read from the repository's objects.

    Raises:
        RefusedError: `source_git_unreadable` if git fails.
    """
    return checked(run_git(source_root, ["cat-file", "blob", f"{commit}:{path}"]))


def committed_file(source_root: Path, commit: str, relative: str) -> bytes:
    """Return the bytes of one pinned file at the commit, refusing it unless it is a regular file.

    Raises:
        RefusedError: `source_file_missing`, `source_file_not_regular` or `source_file_too_large`.
    """
    entry = git_entry(source_root, commit, relative)
    mode, kind = entry if entry is not None else ("", "")
    if entry is None:
        raise RefusedError("source_file_missing")
    if mode not in REGULAR_MODES or kind != "blob":
        raise RefusedError("source_file_not_regular")
    content = git_blob(source_root, commit, relative)
    if len(content) > MAX_SOURCE_FILE:
        raise RefusedError("source_file_too_large")
    return content


def safe_path(root: Path, relative: str, linked: str) -> Path:
    """Return root/relative, refusing a link at any part below root and a result outside it.

    Raises:
        RefusedError: with `linked` if a part below root is a symbolic link, or
        `path_outside_root` if the path resolves outside root.
    """
    path = root
    for part in Path(relative).parts:
        path = path / part
        if path.is_symlink():
            raise RefusedError(linked)
    if not path.resolve().is_relative_to(root.resolve()):
        raise RefusedError("path_outside_root")
    return path


def read_under(root: Path, relative: str, kind: str, limit: int) -> bytes:
    """Return a regular file's bytes under root, refusing a link, a missing or unreadable file.

    Raises:
        RefusedError: with `<kind>_symlink`, `<kind>_missing`, `<kind>_too_large` or
        `<kind>_unreadable`.
    """
    path = safe_path(root, relative, f"{kind}_symlink")
    if not path.is_file():
        raise RefusedError(f"{kind}_missing")
    content = b""
    try:
        if path.stat().st_size > limit:
            raise RefusedError(f"{kind}_too_large")
        content = path.read_bytes()
    except OSError as error:
        raise RefusedError(f"{kind}_unreadable") from error
    return content


def decode(content: bytes, kind: str) -> str:
    """Return the text of some bytes as UTF-8.

    Raises:
        RefusedError: `<kind>_not_utf8` when the bytes are not UTF-8.
    """
    text = ""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RefusedError(f"{kind}_not_utf8") from error
    return text


def existing_under(root: Path, relative: str, kind: str) -> bytes | None:
    """Return a file's bytes under root, or None when there is no file there yet.

    Raises:
        RefusedError: if a part below root is a link, or the file is not a readable plain file.
    """
    path = safe_path(root, relative, f"{kind}_symlink")
    if not path.exists():
        return None
    return read_under(root, relative, kind, MAX_SOURCE_FILE)


def sha256_hex(content: bytes) -> str:
    """Return the sha256 hex digest of some bytes."""
    return hashlib.sha256(content).hexdigest()


def check_owner_shape(lines: list[str]) -> None:
    """Refuse owner values with a document marker, or with the digest key in any other shape.

    The key must stand alone at column 0 as `demo1_gate_image_digest: ...`; a quoted key, a space
    before the colon, or an indented key would be a second answer beside the one the carry writes.

    Raises:
        RefusedError: `owner_vars_key_odd_shape`, `owner_vars_document_end` or
        `owner_vars_second_document`.
    """
    for index, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        if OWNER_DIGEST_WORD.search(line) and not line.startswith(f"{OWNER_DIGEST_KEY} "):
            raise RefusedError("owner_vars_key_odd_shape")
        if line.rstrip() == "...":
            raise RefusedError("owner_vars_document_end")
        if index > 0 and line.rstrip() == "---":
            raise RefusedError("owner_vars_second_document")


def set_owner_digest(text: str, digest_hex: str) -> str:
    """Return the owner values with the digest line added, or replaced; every other byte kept.

    Raises:
        RefusedError: if the file has no final newline, repeats the key, has a document marker, or
        the key's line is not the shape the role reads.
    """
    if not text.endswith("\n"):
        raise RefusedError("owner_vars_no_final_newline")
    lines = text.split("\n")[:-1]
    check_owner_shape(lines)
    heads = [index for index, line in enumerate(lines) if line.startswith(OWNER_DIGEST_KEY)]
    if len(heads) > 1:
        raise RefusedError("owner_vars_digest_repeated")
    line = f"{OWNER_DIGEST_KEY} 'sha256:{digest_hex}'"
    if not heads:
        lines.append(line)
    else:
        if OWNER_DIGEST_LINE.match(lines[heads[0]]) is None:
            raise RefusedError("owner_vars_digest_shape")
        lines[heads[0]] = line
    return "\n".join(lines) + "\n"


def set_vars_pins(text: str, commit: str, pins: dict[str, str]) -> str:
    """Return the role vars with the source commit and each pinned file's hash set.

    Raises:
        RefusedError: unless the source line, and each pinned path's single hash line, are in the
        shape the role reads.
    """
    lines = text.split("\n")
    heads = [index for index, line in enumerate(lines) if line.startswith(VARS_SOURCE_KEY)]
    if len(heads) != 1 or VARS_SOURCE_LINE.match(lines[heads[0]]) is None:
        raise RefusedError("vars_source_shape")
    lines[heads[0]] = f"{VARS_SOURCE_KEY} {commit}"
    for path, digest in pins.items():
        marks = [index for index, line in enumerate(lines) if line == f"  - path: {path}"]
        if len(marks) != 1 or marks[0] + 1 >= len(lines):
            raise RefusedError("vars_path_shape")
        if VARS_HASH_LINE.match(lines[marks[0] + 1]) is None:
            raise RefusedError("vars_hash_shape")
        lines[marks[0] + 1] = f"    sha256: {digest}"
    return "\n".join(lines)


def replace_file(path: Path, content: bytes) -> None:
    """Replace a file's bytes through a temporary file in its directory, then rename it over.

    A new file gets mode 0644; an existing one keeps its mode.
    """
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".carry-")
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(content)
        Path(name).chmod(mode)
        Path(name).replace(path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def restore(done: list[Change]) -> None:
    """Put back each file already changed, last first, and go on past any that cannot be put back.

    Raises:
        RefusedError: `rollback_failed` after every file has been tried, if any could not be put
        back. Earlier files may then still hold their new bytes, and the reason says so.
    """
    failed = False
    for change in reversed(done):
        try:
            if change.original is None:
                change.path.unlink(missing_ok=True)
            else:
                replace_file(change.path, change.original)
        except OSError:
            failed = True
    if failed:
        raise RefusedError("rollback_failed")


def apply(changes: list[Change]) -> None:
    """Write each change in order; if one fails, put the earlier ones back.

    Raises:
        RefusedError: `write_failed` after a clean rollback, or `rollback_failed`.
    """
    done: list[Change] = []
    try:
        for change in changes:
            change.path.parent.mkdir(parents=True, exist_ok=True)
            replace_file(change.path, change.new)
            done.append(change)
    except OSError as error:
        restore(done)
        raise RefusedError("write_failed") from error


def set_carried_digest(text: str, digest_hex: str) -> str:
    """Return the carried-images list with the demo gate's digest set, in the same layout.

    Raises:
        RefusedError: `carried_list_unreadable` if the text is not JSON, `carried_list_layout` if
        re-serialising it would change any byte but the digest, `carried_list_entry_shape` unless
        exactly one entry is the demo gate's.
    """
    try:
        document = json.loads(text)
    except ValueError:
        raise RefusedError("carried_list_unreadable") from None
    rendered = json.dumps(document, indent=2) + "\n"
    if rendered != text:
        raise RefusedError("carried_list_layout")
    entries = [e for e in as_object(document).get("images", []) if isinstance(e, dict)]
    matching = [e for e in entries if e.get("name") == CARRIED_NAME]
    if len(matching) != 1:
        raise RefusedError("carried_list_entry_shape")
    matching[0]["digest"] = f"sha256:{digest_hex}"
    return json.dumps(document, indent=2) + "\n"


def carry(
    role: Path,
    owner_vars: Path,
    digest: str,
    verified: Path,
    source_root: Path,
    *,
    write: bool,
) -> list[str]:
    """Check everything, build every new file's bytes, and write them only when asked.

    Returns the lines to print. Nothing is written unless every check has passed.

    Raises:
        RefusedError: any check fails.
    """
    if DIGEST_ARGUMENT.match(digest) is None:
        raise RefusedError("digest_malformed")
    digest_hex = digest.removeprefix("sha256:")
    commit = check_attestation(
        read_under(verified.parent, verified.name, "verified", MAX_VERIFIED), digest_hex
    )
    if not git_commit_exists(source_root, commit):
        raise RefusedError("source_commit_absent")
    contents = {name: committed_file(source_root, commit, name) for name in PINNED_FILES}
    pins = {name: sha256_hex(content) for name, content in contents.items()}
    owner_original = read_under(owner_vars.parent, owner_vars.name, "owner_vars", MAX_TEXT)
    vars_original = read_under(role, VARS_RELATIVE, "vars", MAX_TEXT)
    owner_new = set_owner_digest(decode(owner_original, "owner_vars"), digest_hex)
    vars_new = set_vars_pins(decode(vars_original, "vars"), commit, pins)
    carried = owner_vars.parent.parent.joinpath(*CARRIED_RELATIVE)
    carried_original = read_under(carried.parent, carried.name, "carried", MAX_TEXT)
    carried_new = set_carried_digest(decode(carried_original, "carried"), digest_hex)
    changes = [
        Change(owner_vars, owner_original, owner_new.encode("utf-8")),
        Change(role / VARS_RELATIVE, vars_original, vars_new.encode("utf-8")),
        Change(carried, carried_original, carried_new.encode("utf-8")),
    ]
    for name, content in contents.items():
        relative = f"{VENDORED_RELATIVE}/{name}"
        changes.append(
            Change(
                safe_path(role, relative, "copy_symlink"),
                existing_under(role, relative, "copy"),
                content,
            )
        )
    pending = [change for change in changes if change.original != change.new]
    if not pending:
        return ["carry=UNCHANGED (the pins already name this image; nothing written)"]
    if not write:
        return [
            f"carry=CHECKED digest=sha256:{digest_hex} commit={commit} "
            f"files={len(pending)} (nothing written; add --write)"
        ]
    apply(pending)
    return [f"carry=WRITTEN digest=sha256:{digest_hex} commit={commit} files={len(pending)}"]


def main(argv: Sequence[str] | None = None) -> int:
    """Run the tool; return its exit status: 0 done or unchanged, 1 refused, 2 usage."""
    parser = Parser(allow_abbrev=False, description=__doc__.split("\n", 1)[0])
    parser.add_argument("--digest", required=True, help="the pushed image digest, sha256:HEX")
    parser.add_argument(
        "--verified",
        required=True,
        type=Path,
        help="the output of `gh attestation verify --format json` for that digest",
    )
    parser.add_argument(
        "--source-root",
        required=True,
        type=Path,
        help="a clone that holds the attested commit; only that commit's objects are read, "
        "never its working files",
    )
    parser.add_argument(
        "--role-dir", type=Path, default=ROLE_DEFAULT, help="the role to carry into"
    )
    parser.add_argument(
        "--owner-vars", type=Path, default=OWNER_VARS_DEFAULT, help="the host's owner values file"
    )
    parser.add_argument(
        "--write", action="store_true", help="write the files; without it, check only"
    )
    try:
        args = parser.parse_args(argv)
    except UsageError:
        print("carry=REFUSED reason=usage_error")
        return 2
    try:
        lines = carry(
            args.role_dir,
            args.owner_vars,
            args.digest,
            args.verified,
            args.source_root,
            write=args.write,
        )
    except RefusedError as refusal:
        print(f"carry=REFUSED reason={refusal.reason}")
        return 1
    except OSError:
        print("carry=REFUSED reason=io_error")
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
