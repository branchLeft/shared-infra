#!/usr/bin/python
"""The demo lifecycle worker's request-signing key, made on the host once and kept.

The key is a file of exactly 32 raw bytes: an Ed25519 seed, which the worker reads as it is. It is
made here, on the host, from ``os.urandom``, and its private half never leaves the host. Only the
public half is returned, as 64 lower-case hex digits, and the role publishes it for the demo host.

Present: the bytes are never rewritten. A link, a file that is not a regular file, or a size other
than 32 is refused with a fixed code and nothing is changed. Its owner and mode are corrected when
they differ from the worker's uid and the given group at mode 0400. A stopped earlier run may have
left the temporary name beside the key: when that name is the key's own second name (the same inode,
two names in all) it is removed; any other temporary name is removed as a leftover, by name and
without following it. Any other second name of the key is refused.

Check mode writes nothing. The seed is handed to ``openssl`` on standard input only, so it is never
in an argument, an environment variable, a message or the result.
"""

import os
import shutil
import stat
import subprocess
from dataclasses import dataclass
from typing import Final

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: control_plane_lifecycle_key
short_description: Make the demo lifecycle worker's request-signing key once, and keep it
description:
  - Makes a file of 32 random bytes (an Ed25519 seed) when there is none, and returns the public
      half as 64 lower-case hex digits.
  - When the file is there, never rewrites its bytes; it corrects the owner and mode only, and
      refuses a link, a non-regular file or a file of another size with a fixed code.
  - Check mode reads and writes nothing; it reports whether the file would be made.
version_added: "1.0.0"
author:
  - branchLeft
options:
  path:
    description: The private half, a file of exactly 32 raw bytes.
    type: path
    required: true
  uid:
    description: The owner of the file.
    type: int
    required: true
  gid:
    description: The group of the file.
    type: int
    required: true
attributes:
  check_mode:
    support: full
    description: Writes nothing in check mode.
  diff_mode:
    support: none
    description: The seed is never shown.
"""

EXAMPLES = r"""
- name: Make the worker's request-signing key once, and read its public half
  control_plane_lifecycle_key:
    path: /etc/branchleft/demo-lifecycle/broker-signing-key
    uid: 10102
    gid: 0
  no_log: true
  diff: false
"""

RETURN = r"""
state:
  description: Whether the key was made, kept, cleaned (a leftover temporary name removed), or would
      be made or cleaned in check mode.
  returned: always
  type: str
  sample: made
public_hex:
  description: The public half, 64 lower-case hex digits; empty when no key exists in check mode.
  returned: always
  type: str
changed:
  description: Whether the key was made, its owner or mode corrected, or a leftover temporary name
      removed.
  returned: always
  type: bool
"""

KEY_BYTES: Final = 32
KEY_MODE: Final = 0o400
TEMPORARY_SUFFIX: Final = ".making"
# The PKCS#8 wrapper of a raw Ed25519 seed, which openssl reads from standard input as DER.
PKCS8_PREFIX: Final = bytes.fromhex("302e020100300506032b657004220420")
# The public half in SubjectPublicKeyInfo form: a 12-byte prefix and the 32 public bytes.
PUBLIC_DER_LENGTH: Final = 44


class KeyRefusedError(Exception):
    """A refusal, carried by its fixed code only: the file's bytes are never in the message."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class KeyResult:
    state: str
    public_hex: str
    changed: bool


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _read_exact(fd: int) -> bytes:
    chunks: list[bytes] = []
    remaining = KEY_BYTES + 1
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _public_hex(seed: bytes) -> str:
    """The public half of the seed, from openssl; the seed goes in on standard input only.

    Raises:
        KeyRefusedError: when openssl is missing or does not return the public half.
    """
    openssl = shutil.which("openssl")
    if openssl is None:
        raise KeyRefusedError("openssl-missing")
    # The argument list is fixed, has no shell and carries no input from outside (S603).
    completed = subprocess.run(  # noqa: S603
        [openssl, "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=PKCS8_PREFIX + seed,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0 or len(completed.stdout) != PUBLIC_DER_LENGTH:
        raise KeyRefusedError("openssl-failed")
    return completed.stdout[-KEY_BYTES:].hex()


def _temporary_path(path: str) -> str:
    return os.path.join(os.path.dirname(path), os.path.basename(path) + TEMPORARY_SUFFIX)


def _is_temporary_name_of(path: str, info: os.stat_result) -> bool:
    """Whether the temporary name is a regular file with the key's device and inode.

    The name is opened without following a link and without blocking on a pipe; a link, a missing
    name or anything else is not the key's second name.
    """
    try:
        fd = os.open(_temporary_path(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return False
    try:
        other = os.fstat(fd)
    finally:
        os.close(fd)
    return (
        stat.S_ISREG(other.st_mode) and other.st_dev == info.st_dev and other.st_ino == info.st_ino
    )


def _read_seed(path: str, expected: os.stat_result) -> bytes:
    """The 32 bytes of a regular file, opened without following a link and checked after opening.

    Raises:
        KeyRefusedError: when the file is a link, not regular, not the expected file, or not
            32 bytes.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise KeyRefusedError("link") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise KeyRefusedError("not-regular")
        if (info.st_dev, info.st_ino, info.st_nlink) != (
            expected.st_dev,
            expected.st_ino,
            expected.st_nlink,
        ):
            raise KeyRefusedError("link")
        seed = _read_exact(fd)
    finally:
        os.close(fd)
    if len(seed) != KEY_BYTES:
        raise KeyRefusedError("size")
    return seed


def _sync_directory(directory: str) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _remove_quietly(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _make(path: str, uid: int, gid: int, check_mode: bool) -> KeyResult:
    """Make the key once, from random bytes, by a new file linked into place.

    Raises:
        KeyRefusedError: when the key appeared meanwhile, or openssl does not answer.
    """
    if check_mode:
        return KeyResult("would-make", "", True)
    directory = os.path.dirname(path)
    temporary = _temporary_path(path)
    # A stopped earlier run may have left its temporary file; only that fixed name is removed.
    _remove_quietly(temporary)
    seed = os.urandom(KEY_BYTES)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, KEY_MODE)
    try:
        _write_all(fd, seed)
        os.fchown(fd, uid, gid)
        os.fchmod(fd, KEY_MODE)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        public = _public_hex(seed)
        # A hard link never replaces an existing file; if one appeared meanwhile, it is refused.
        os.link(temporary, path)
    except FileExistsError as exc:
        raise KeyRefusedError("already-there") from exc
    finally:
        _remove_quietly(temporary)
    _sync_directory(directory)
    return KeyResult("made", public, True)


def _keep(path: str, info: os.stat_result, uid: int, gid: int, check_mode: bool) -> KeyResult:
    """Keep the existing key's bytes; correct its owner and mode when they differ.

    A temporary name beside the key is removed after the public half is read: the key's own
    second name left by a stopped run, or any other leftover at that name, by name and unfollowed.

    Raises:
        KeyRefusedError: when the file is refused, or openssl does not answer.
    """
    temporary = _temporary_path(path)
    leftover = os.path.lexists(temporary)
    corrected = stat.S_IMODE(info.st_mode) != KEY_MODE or info.st_uid != uid or info.st_gid != gid
    public = _public_hex(_read_seed(path, info))
    if not check_mode:
        if corrected:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fchown(fd, uid, gid)
                os.fchmod(fd, KEY_MODE)
            finally:
                os.close(fd)
        if leftover:
            _remove_quietly(temporary)
            _sync_directory(os.path.dirname(path))
    if leftover:
        state = "would-clean" if check_mode else "cleaned"
    else:
        state = "kept"
    return KeyResult(state, public, corrected or leftover)


def ensure_key(path: str, uid: int, gid: int, check_mode: bool) -> KeyResult:
    """Make the key if there is none, otherwise keep it.

    Raises:
        KeyRefusedError: for a file at the path that is not a 32-byte regular file.
    """

    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return _make(path, uid, gid, check_mode)
    except OSError as exc:
        raise KeyRefusedError("unreadable") from exc
    if stat.S_ISLNK(info.st_mode):
        raise KeyRefusedError("link")
    if not stat.S_ISREG(info.st_mode):
        raise KeyRefusedError("not-regular")
    if info.st_nlink == 2:
        # Two names are allowed only when the second is the module's own temporary name.
        if not _is_temporary_name_of(path, info):
            raise KeyRefusedError("link")
    elif info.st_nlink != 1:
        raise KeyRefusedError("link")
    if info.st_size != KEY_BYTES:
        raise KeyRefusedError("size")
    return _keep(path, info, uid, gid, check_mode)


def main() -> None:
    """Run as an Ansible module."""
    module = AnsibleModule(
        argument_spec={
            "path": {"type": "path", "required": True},
            "uid": {"type": "int", "required": True},
            "gid": {"type": "int", "required": True},
        },
        supports_check_mode=True,
    )
    params = module.params
    try:
        result = ensure_key(
            str(params["path"]), int(params["uid"]), int(params["gid"]), module.check_mode
        )
    except KeyRefusedError as exc:
        module.fail_json(msg=f"control_plane[lifecycle-key]: {exc.code}")
    module.exit_json(
        changed=result.changed,
        state=result.state,
        public_hex=result.public_hex,
    )


if __name__ == "__main__":
    main()
