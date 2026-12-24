#!/usr/bin/python
"""The ed25519 key pair of a mail path, made on the host once and kept.

The private half is ``<path>`` and the public half is ``<path>.pub``, both in one directory that
must already exist as a real directory (a link or any other kind is refused). The pair is made by
the host's own ``ssh-keygen`` with an empty passphrase, in a working directory ``<path>.making``
beside the key. The private half is linked to ``<path>`` only once it is whole; a link never
replaces a file. The bytes of an existing key are never rewritten: only its owner and mode are
corrected, and a public half that is missing or holds another key is written again.

Stops, and what each leaves behind:
- after the working directory is made, before ``ssh-keygen`` ends: the working directory holds
  partial files and no ``<path>``; the next run removes its two known names and the directory,
  then makes the pair again.
- after ``ssh-keygen`` ends, before the private half is linked: the working directory holds a whole
  pair and no ``<path>``; the next run removes it and makes a new pair.
- after the private half is linked, before the public half is linked: ``<path>`` is whole and has
  two names (the second in the working directory); the next run keeps the key, writes the public
  half from the private one, and removes the working directory.
- after the public half is linked, before the working directory is removed: the next run keeps
  the key and removes the leftovers.
Every run that finds a file it does not know (in the working directory or as a second name of the
key) refuses it by code and changes nothing more.

Check mode writes nothing and reports what it would do. Nothing secret is in an argument, a
message, a result or the log: ``ssh-keygen`` is run with its output captured, its standard input
closed, and only fixed refusal codes are reported.
"""

import os
import shutil
import stat
import subprocess
from dataclasses import dataclass
from typing import Final

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: path_key
short_description: Make a mail path's ed25519 key pair once, and keep it
description:
  - Makes the private half at <path> and the public half at <path>.pub when there is no key.
  - When the key is there, never rewrites its bytes; it corrects the owner and mode of the private
      half and writes the public half again from it when that is missing or holds another key.
  - Refuses a link, a file that is not a key, an unknown leftover, or a directory that is missing or
      is not a real directory, by a fixed code. No key text is returned or reported.
  - Check mode reads and writes nothing except its checks of the key.
version_added: "1.0.0"
author:
  - branchLeft
options:
  path:
    description: The private half. Its directory must exist and be a real directory.
    type: path
    required: true
  comment:
    description: The comment written into the public half when it is made or written again.
    type: str
    required: true
  uid:
    description: The owner of both halves.
    type: int
    required: true
  gid:
    description: The group of both halves.
    type: int
    required: true
attributes:
  check_mode:
    support: full
    description: Writes nothing in check mode; reports what it would do.
  diff_mode:
    support: none
    description: No key text is ever shown, so there is no diff.
"""

EXAMPLES = r"""
- name: Make the pair of a keyed host once
  path_key:
    path: /etc/branchleft/spool-paths/appt1.key
    comment: ops1-spool-path
    uid: 0
    gid: 0
  no_log: true
  diff: false
"""

RETURN = r"""
state:
  description: >-
    made (a new pair was made), kept (the pair was there and was not changed except for its owner,
    mode or a leftover), repaired (the public half was written again), would-make or
    would-repair (check mode).
  returned: always
  type: str
  sample: kept
changed:
  description: Whether a file was made, written, corrected or removed, or would be in check mode.
  returned: always
  type: bool
"""

PUBLIC_PREFIX: Final = "ssh-ed25519 "
PRIVATE_MODE: Final = 0o600
PUBLIC_MODE: Final = 0o644
WORKING_SUFFIX: Final = ".making"
PUBLIC_SUFFIX: Final = ".pub"


class KeyRefusedError(Exception):
    """A refusal, carried by its fixed code only: no file's bytes are in the message."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class KeyResult:
    state: str
    changed: bool


def _which_keygen() -> str:
    keygen = shutil.which("ssh-keygen")
    if keygen is None:
        raise KeyRefusedError("ssh-keygen-missing")
    return keygen


def _run_keygen(args: list[str]) -> bytes:
    """Run ssh-keygen with a closed standard input and captured output; return its standard output.

    Raises:
        KeyRefusedError: when ssh-keygen is missing or does not succeed.
    """
    keygen = _which_keygen()
    # The argument list is fixed and carries no input from outside, and there is no shell (S603).
    completed = subprocess.run(  # noqa: S603
        [keygen, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        raise KeyRefusedError("keygen-failed")
    return completed.stdout


def _working_path(path: str) -> str:
    return path + WORKING_SUFFIX


def _public_path(path: str) -> str:
    return path + PUBLIC_SUFFIX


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


def _known_names(path: str) -> set[str]:
    return {os.path.basename(path), os.path.basename(_public_path(path))}


def _working_leftovers(path: str) -> bool:
    """Whether a working directory is left at the key's name; refuse anything unknown in it.

    The working directory is looked at without following a link. Only its two known names are
    accepted, and they are removed by name and not followed. Returns False when there is none.

    Raises:
        KeyRefusedError: when the working name is a link, not a directory, or holds any other name.
    """
    working = _working_path(path)
    try:
        info = os.lstat(working)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode):
        raise KeyRefusedError("leftover-unknown")
    names = set(os.listdir(working))
    if not names <= _known_names(path):
        raise KeyRefusedError("leftover-unknown")
    return True


def _clean_working(path: str) -> None:
    """Remove the two known names of the working directory, then the directory, then sync."""
    working = _working_path(path)
    for name in _known_names(path):
        _remove_quietly(os.path.join(working, name))
    os.rmdir(working)
    _sync_directory(os.path.dirname(path))


def _directory_check(path: str, check_mode: bool) -> bool:
    """Whether the key's directory is missing (in check mode only), after the real-directory check.

    Raises:
        KeyRefusedError: when the directory is missing outside check mode, or is not a real
            directory.
    """
    directory = os.path.dirname(path)
    try:
        info = os.lstat(directory)
    except FileNotFoundError:
        if check_mode:
            return True
        raise KeyRefusedError("directory-missing") from None
    if not stat.S_ISDIR(info.st_mode):
        raise KeyRefusedError("directory-not-real")
    return False


def _make(path: str, comment: str, uid: int, gid: int, check_mode: bool) -> KeyResult:
    """Make the pair once, by a working directory, and link the private half into place.

    Raises:
        KeyRefusedError: when the key appears meanwhile, or ssh-keygen is missing or fails.
    """
    if check_mode:
        return KeyResult("would-make", True)
    _which_keygen()
    # A regular file at the public name with no private half is an orphan of an earlier failed run;
    # the pair made now replaces it. A link or any other kind there is refused before anything
    # is changed.
    orphan = _public_name_is_orphan(path)
    if _working_leftovers(path):
        _clean_working(path)
    working = _working_path(path)
    os.mkdir(working, 0o700)
    private = os.path.join(working, os.path.basename(path))
    public = os.path.join(working, os.path.basename(_public_path(path)))
    try:
        _run_keygen(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", private])
        for name, mode in ((private, PRIVATE_MODE), (public, PUBLIC_MODE)):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fchown(fd, uid, gid)
                os.fchmod(fd, mode)
                os.fsync(fd)
            finally:
                os.close(fd)
        # A hard link never replaces an existing file: an existing key is refused, not overwritten.
        os.link(private, path)
    except FileExistsError:
        _clean_working(path)
        raise KeyRefusedError("already-there") from None
    except KeyRefusedError:
        _clean_working(path)
        raise
    _sync_directory(os.path.dirname(path))
    # The private half is whole now. If the public name is taken, the key is kept and the next run
    # repairs the public half, so the working directory is left for that run to clean.
    try:
        if orphan:
            # Replaces the orphan public file; the name was checked as a regular file, not a link.
            os.replace(public, _public_path(path))
        else:
            os.link(public, _public_path(path))
    except FileExistsError:
        raise KeyRefusedError("already-there") from None
    _sync_directory(os.path.dirname(path))
    _clean_working(path)
    return KeyResult("made", True)


def _public_name_is_orphan(path: str) -> bool:
    """Whether a regular file of the public name exists with no private half beside it.

    Returns False when there is no public name. The name is looked at without following a link.

    Raises:
        KeyRefusedError: when the public name is a link or is not a regular file.
    """
    try:
        info = os.lstat(_public_path(path))
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(info.st_mode):
        raise KeyRefusedError("link")
    if not stat.S_ISREG(info.st_mode):
        raise KeyRefusedError("not-regular")
    return True


def _second_name_ok(path: str, info: os.stat_result) -> bool:
    """Whether the key's second name is the module's own private name in the working directory."""
    try:
        other = os.lstat(os.path.join(_working_path(path), os.path.basename(path)))
    except FileNotFoundError:
        return False
    return (
        stat.S_ISREG(other.st_mode) and other.st_dev == info.st_dev and other.st_ino == info.st_ino
    )


def _public_line(path: str) -> str:
    """The public half as ssh-keygen reads it from the private half, or refused.

    Raises:
        KeyRefusedError: when the file is not read as an ed25519 key with no passphrase.
    """
    try:
        output = _run_keygen(["-y", "-P", "", "-f", path]).decode("utf-8", "replace")
    except KeyRefusedError as exc:
        if exc.code == "keygen-failed":
            raise KeyRefusedError("not-a-key") from None
        raise
    if not output.startswith(PUBLIC_PREFIX):
        raise KeyRefusedError("not-a-key")
    return output.strip()


def _same_key(text: str, line: str) -> bool:
    """Whether a public file holds the same key type and body as the line, ignoring the comment."""
    return text.split()[:2] == line.split()[:2]


def _write_public(path: str, line: str, comment: str, uid: int, gid: int) -> None:
    """Write the public half by a temporary name, then replace the file of that name."""
    public = _public_path(path)
    temporary = public + ".tmp"
    _remove_quietly(temporary)
    body = f"{line} {comment}\n".encode()
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, PUBLIC_MODE)
    try:
        view = memoryview(body)
        while view:
            view = view[os.write(fd, view) :]
        os.fchown(fd, uid, gid)
        os.fchmod(fd, PUBLIC_MODE)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, public)
    _sync_directory(os.path.dirname(path))


def _correct_owner_and_mode(path: str, info: os.stat_result, uid: int, gid: int) -> None:
    """Set the owner and mode of the private half on the file that was checked, by its inode.

    Raises:
        KeyRefusedError: when the file opened is not the regular file that was checked.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        now = os.fstat(fd)
        if not stat.S_ISREG(now.st_mode) or (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
            raise KeyRefusedError("link")
        os.fchown(fd, uid, gid)
        os.fchmod(fd, PRIVATE_MODE)
        os.fsync(fd)
    finally:
        os.close(fd)


def _keep(path: str, comment: str, uid: int, gid: int, check_mode: bool) -> KeyResult:
    """Keep the existing key; correct its owner and mode; repair the public half if it is wrong.

    Raises:
        KeyRefusedError: when the private half or a public name is refused, or ssh-keygen fails.
    """
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise KeyRefusedError("unreadable") from exc
    if stat.S_ISLNK(info.st_mode):
        raise KeyRefusedError("link")
    if not stat.S_ISREG(info.st_mode):
        raise KeyRefusedError("not-regular")
    if info.st_nlink == 2:
        if not _second_name_ok(path, info):
            raise KeyRefusedError("link")
    elif info.st_nlink != 1:
        raise KeyRefusedError("link")
    leftover = _working_leftovers(path)
    corrected = (
        stat.S_IMODE(info.st_mode) != PRIVATE_MODE or info.st_uid != uid or info.st_gid != gid
    )
    if corrected and not check_mode:
        # ssh-keygen refuses a private key that others can read, so the owner and mode are set
        # before the key is read. The file is opened without following a link and must be the same
        # file that was checked.
        _correct_owner_and_mode(path, info, uid, gid)
    if corrected and check_mode:
        # Not read in check mode: while others can read it, ssh-keygen would refuse the key.
        return KeyResult("would-repair", True)
    line = _public_line(path)
    public = _public_path(path)
    try:
        public_info = os.lstat(public)
    except FileNotFoundError:
        public_info = None
    if public_info is not None and stat.S_ISLNK(public_info.st_mode):
        raise KeyRefusedError("link")
    if public_info is None:
        write_public = True
    else:
        if not stat.S_ISREG(public_info.st_mode):
            raise KeyRefusedError("not-regular")
        with open(public, "rb") as handle:
            text = handle.read(4096).decode("utf-8", "replace")
        write_public = not _same_key(text, line)

    if not check_mode:
        if write_public:
            _write_public(path, line, comment, uid, gid)
        if leftover:
            _clean_working(path)
    changed = corrected or write_public or leftover
    if write_public:
        return KeyResult("would-repair" if check_mode else "repaired", True)
    return KeyResult("kept", changed)


def ensure_key(path: str, comment: str, uid: int, gid: int, check_mode: bool) -> KeyResult:
    """Make the pair if there is no key at the path, otherwise keep it.

    Raises:
        KeyRefusedError: for a refusal, by its fixed code.
    """
    if _directory_check(path, check_mode):
        return KeyResult("would-make", True)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return _make(path, comment, uid, gid, check_mode)
    return _keep(path, comment, uid, gid, check_mode)


def main() -> None:
    """Run as an Ansible module."""
    module = AnsibleModule(
        argument_spec={
            "path": {"type": "path", "required": True},
            "comment": {"type": "str", "required": True},
            "uid": {"type": "int", "required": True},
            "gid": {"type": "int", "required": True},
        },
        supports_check_mode=True,
    )
    params = module.params
    try:
        result = ensure_key(
            str(params["path"]),
            str(params["comment"]),
            int(params["uid"]),
            int(params["gid"]),
            module.check_mode,
        )
    except KeyRefusedError as exc:
        module.fail_json(msg=f"spool_paths[path-key]: {exc.code}")
    module.exit_json(changed=result.changed, state=result.state)


if __name__ == "__main__":
    main()
