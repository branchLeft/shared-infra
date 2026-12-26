#!/usr/bin/python
"""Make one drain token file on this host, once: 32 random bytes written as 64 lower-case hex.

The collector reads the token of each host it drains from `<dir>/<slug>`, and the look on ops1
prints the file's SHA-256 only for exactly that shape (LOOK_DIGEST_SHAPES in the pull_trigger
program). This module makes the file in that shape and never replaces one it finds.

- An existing file is left alone when it is a regular file, not a link, of the owner and mode asked
  for, and holds exactly 64 lower-case hex characters with no line end. Anything else is refused by
  the file's name and the reason, and nothing is written.
- A missing file is made whole or not at all: the value goes into a file of its own name created
  with O_EXCL and no link followed, is given its owner and mode, is synced, and is then linked to
  the file's name, which fails if another file has appeared there meanwhile. A crash leaves a
  temporary name at most, which the next run removes.
- The value is in no argument, result, message or exception. Under check mode nothing is written.
"""

import errno
import os
import re
import secrets
import stat
from typing import Final

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: drain_token
short_description: Make one drain token file, once, never replacing an existing one
description:
  - Makes I(path) as 64 lower-case hex characters with no line end, owned by I(owner_uid) and
    I(owner_gid), with I(mode). An existing good file is left alone; a bad one is refused by name.
options:
  path:
    type: str
    required: true
  owner_uid:
    type: int
    required: true
  owner_gid:
    type: int
    required: true
  mode:
    type: int
    required: true
"""

TOKEN_HEX: Final = re.compile(r"[0-9a-f]{64}")
TOKEN_BYTES: Final = 32
TOKEN_FILE_BYTES: Final = 64
TEMP_SUFFIX: Final = ".new"
READ_LIMIT: Final = TOKEN_FILE_BYTES + 1


class TokenRefusedError(Exception):
    """A file that is there and is not a good token. Names the path and reason, never a value."""

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"{path}: {reason}, refused and not replaced")


def _good_existing(path: str, uid: int, gid: int, mode: int) -> bool:
    """True for a good token, False when absent.

    Raises:
        TokenRefusedError: the file is there and is not a good token.
    """
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(before.st_mode):
        raise TokenRefusedError(path, "not a regular file")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_size != TOKEN_FILE_BYTES:
            raise TokenRefusedError(path, "wrong length or not a regular file")
        if opened.st_uid != uid or opened.st_gid != gid or stat.S_IMODE(opened.st_mode) != mode:
            raise TokenRefusedError(path, "owner or mode differs")
        raw = os.read(descriptor, READ_LIMIT)
    finally:
        os.close(descriptor)
    if TOKEN_HEX.fullmatch(raw.decode("latin-1")) is None:
        raise TokenRefusedError(path, "not 64 lower-case hex characters with no line end")
    return True


def _remove_stale_temp(temp: str) -> None:
    try:
        os.unlink(temp)
    except FileNotFoundError:
        return


def _make(path: str, uid: int, gid: int, mode: int) -> None:
    temp = path + TEMP_SUFFIX
    _remove_stale_temp(temp)
    value = secrets.token_hex(TOKEN_BYTES).encode("ascii")
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        written = 0
        while written < len(value):
            written += os.write(descriptor, value[written:])
        os.fchown(descriptor, uid, gid)
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        os.link(temp, path, follow_symlinks=False)
    except FileExistsError:
        _remove_stale_temp(temp)
        raise TokenRefusedError(path, "appeared while it was made") from None
    _remove_stale_temp(temp)
    directory = os.open(os.path.dirname(path), os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def run(path: str, uid: int, gid: int, mode: int, check_mode: bool) -> tuple[bool, str]:
    """Return (changed, message). Raises TokenRefusedError for a file that is not a good token."""
    if _good_existing(path, uid, gid, mode):
        if not check_mode:
            _remove_stale_temp(path + TEMP_SUFFIX)
        return False, f"{path}: a good token is already there, left alone"
    if check_mode:
        return True, f"{path}: would be made"
    _make(path, uid, gid, mode)
    return True, f"{path}: made"


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            path=dict(type="str", required=True),
            owner_uid=dict(type="int", required=True),
            owner_gid=dict(type="int", required=True),
            mode=dict(type="int", required=True),
        ),
        supports_check_mode=True,
    )
    path = module.params["path"]
    if not os.path.isabs(path):
        module.fail_json(msg="path must be absolute")
    try:
        changed, message = run(
            path,
            module.params["owner_uid"],
            module.params["owner_gid"],
            module.params["mode"],
            module.check_mode,
        )
    except TokenRefusedError as refused:
        module.fail_json(msg=str(refused))
    except OSError as failure:
        module.fail_json(msg=f"{path}: {errno.errorcode.get(failure.errno or 0, 'error')}")
    module.exit_json(changed=changed, msg=message)


if __name__ == "__main__":
    main()
