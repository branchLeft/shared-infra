#!/usr/bin/python
"""Makes a database login's password and its check value on this host, once, root-only.

The password comes from the operating system's random source and is written only to its own
root-only file. The check value is the stored form a MySQL server keeps for caching_sha2_password:
a fixed prefix, a 20-character salt and the SHA-crypt SHA-256 digest of the password with that salt
(5000 rounds). It is made here, so the password is in no argument, result, diff or log.

Each part runs only when needed: a directory when missing, the password when absent, the check value
when absent or not the one the password makes. A password that is present but not well formed is a
refusal, never a replacement. Every file is written whole to a new 0600 file beside the old one and
renamed over it. A link where a file or directory is due is refused.
"""

from __future__ import annotations

import contextlib
import enum
import hashlib
import hmac
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Final

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: database_login_values
short_description: Make a database login's password and check value on the host, once
description:
  - Makes one login's password (token_urlsafe of 32 bytes) and its MySQL caching_sha2_password
      check value, each in its own root-only file under the given root.
  - Never replaces a well-formed password. Makes the check value only when it is absent or is not
      the one the password makes.
  - Returns action names only. Neither value is ever returned, printed or put in a message.
version_added: "1.0.0"
author:
  - branchLeft
options:
  name:
    description: The login's short lower-case name, one directory under root.
    type: str
    required: true
  root:
    description: The directory that holds one directory per name. Made when missing.
    type: path
    required: true
attributes:
  check_mode:
    support: full
    details: Reads what is there and reports what a run would do. Writes nothing.
"""

EXAMPLES = r"""
- name: Make a login's password and check value
  database_login_values:
    name: tenants-db-dump
    root: /etc/branchleft/database-logins
  no_log: true
"""

RETURN = r"""
actions:
  description: What was done, or in check mode would be done, by name. No value.
  returned: always
  type: list
  elements: str
"""

NAME: Final = re.compile(r"[a-z][a-z0-9-]{0,30}")
PASSWORD_LINE: Final = re.compile(r"[A-Za-z0-9_-]{43}\n")
FIRST_FILE_NAME: Final = "password"
CHECK_FILE_NAME: Final = "verifier"
CHECK_LINE: Final = re.compile(r"\$A\$005\$([./0-9A-Za-z]{20})([./0-9A-Za-z]{43})\n")
PREFIX: Final = "$A$005$"
ROUNDS: Final = 5000
SALT_LENGTH: Final = 20
SALT_ALPHABET: Final = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
PASSWORD_BYTES: Final = 32
PASSWORD_READ_LIMIT: Final = 128
CHECK_READ_LIMIT: Final = 256
DIRECTORY_MODE: Final = 0o700
FILE_MODE: Final = 0o600
# The owner of every directory and file this module makes: root. A test sets its own.
OWNER: tuple[int, int] = (0, 0)

# The SHA-crypt output order for a 32-byte digest: ten groups of three bytes, then the last byte
# with a zero before it. Each group is (high, middle, low) as the specification writes them.
GROUPS: Final = (
    (0, 10, 20),
    (21, 1, 11),
    (12, 22, 2),
    (3, 13, 23),
    (24, 4, 14),
    (15, 25, 5),
    (6, 16, 26),
    (27, 7, 17),
    (18, 28, 8),
    (9, 19, 29),
)


class Why(enum.Enum):
    """Every refusal, with its fixed words. None carries a name, a path or a value."""

    NAME = "the login name is not one short lower-case word"
    NOT_DIRECTORY = "a directory of the logins is not a directory, or is a link"
    LINK = "a file of the login is a link, or cannot be opened"
    NOT_REGULAR = "a file of the login is not a regular file"
    TOO_LARGE = "a file of the login is larger than it may be"
    MALFORMED_FIRST_FILE = "the first file of the login is malformed, and is never replaced"


class RefusalError(Exception):
    """A refusal. Its text is one of the fixed words of Why; it carries no value."""

    def __init__(self, why: Why) -> None:
        """Keep the fixed words of the refusal."""
        super().__init__(why.value)


def sha256_crypt_digest(key: bytes, salt: bytes, rounds: int = ROUNDS) -> bytes:
    """Return the SHA-crypt SHA-256 digest of a key and a salt of any length.

    The algorithm is written out in full, step by step, as the specification gives it. The salt is
    used whole: the 16-byte cut that the usual crypt() functions make is not applied here.

    Args:
        key: The password's bytes.
        salt: The salt's bytes, used in full.
        rounds: How many rounds of the final loop run.

    Returns:
        The 32-byte digest.
    """
    key_length = len(key)
    salt_length = len(salt)
    sum_b = hashlib.sha256(key + salt + key).digest()
    sum_a = hashlib.sha256()
    sum_a.update(key)
    sum_a.update(salt)
    remaining = key_length
    while remaining > 32:
        sum_a.update(sum_b)
        remaining -= 32
    sum_a.update(sum_b[:remaining])
    bit = key_length
    while bit > 0:
        sum_a.update(sum_b if bit & 1 else key)
        bit >>= 1
    digest = sum_a.digest()
    dp = hashlib.sha256(key * key_length).digest()
    p_bytes = (dp * (key_length // 32 + 1))[:key_length]
    ds = hashlib.sha256(salt * (16 + digest[0])).digest()
    s_bytes = (ds * (salt_length // 32 + 1))[:salt_length]
    for count in range(rounds):
        step = hashlib.sha256()
        step.update(p_bytes if count & 1 else digest)
        if count % 3:
            step.update(s_bytes)
        if count % 7:
            step.update(p_bytes)
        step.update(digest if count & 1 else p_bytes)
        digest = step.digest()
    return digest


def encode_digest(digest: bytes) -> str:
    """Return the 43 characters of a 32-byte SHA-crypt digest, in the crypt base64 alphabet.

    Raises:
        ValueError: the digest is not 32 bytes.
    """
    if len(digest) != 32:
        raise ValueError
    text = "".join(_groups_24(digest[a], digest[b], digest[c], 4) for a, b, c in GROUPS)
    return text + _groups_24(0, digest[31], digest[30], 3)


def _groups_24(high: int, middle: int, low: int, count: int) -> str:
    """Write one three-byte group as `count` characters, least significant six bits first."""
    word = (high << 16) | (middle << 8) | low
    chars: list[str] = []
    for _ in range(count):
        chars.append(SALT_ALPHABET[word & 0x3F])
        word >>= 6
    return "".join(chars)


def check_value(password: str, salt: str) -> str:
    """Return the stored check value for a password and its 20-character salt."""
    digest = sha256_crypt_digest(password.encode("utf-8"), salt.encode("ascii"))
    return f"{PREFIX}{salt}{encode_digest(digest)}"


def matches(password: str, stored: str) -> bool:
    """Say whether a stored check value (without its line end) is the one this password makes."""
    found = CHECK_LINE.fullmatch(stored + "\n")
    if found is None:
        return False
    return hmac.compare_digest(check_value(password, found.group(1)), stored)


def new_salt() -> str:
    """Return a salt of SALT_LENGTH characters from the crypt alphabet."""
    return "".join(secrets.choice(SALT_ALPHABET) for _ in range(SALT_LENGTH))


def _attributes_differ(info: os.stat_result) -> bool:
    """Say whether a path's owner or group is not the one this module gives its files."""
    return info.st_uid != OWNER[0] or info.st_gid != OWNER[1]


def ensure_directory(path: Path, check: bool, actions: list[str], label: str) -> None:
    """Make a root-only directory when it is missing, or refuse what is there and is not one.

    Raises:
        RefusalError: the path is there and is a link, or is not a directory.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        actions.append(f"make-{label}")
        if not check:
            os.mkdir(path, DIRECTORY_MODE)
            os.chmod(path, DIRECTORY_MODE)
            os.chown(path, *OWNER)
        return
    if not stat.S_ISDIR(info.st_mode):
        raise RefusalError(Why.NOT_DIRECTORY)
    if _attributes_differ(info) or stat.S_IMODE(info.st_mode) != DIRECTORY_MODE:
        actions.append(f"set-{label}-attributes")
        if not check:
            os.chmod(path, DIRECTORY_MODE)
            os.chown(path, *OWNER)


def read_file(path: Path, limit: int) -> bytes | None:
    """Read a regular file that is not a link, up to a limit, or return None when absent.

    Raises:
        RefusalError: the path is a link, is not a regular file, or is larger than the limit.
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise RefusalError(Why.LINK) from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise RefusalError(Why.NOT_REGULAR)
        data = b""
        while len(data) <= limit:
            chunk = os.read(descriptor, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
    finally:
        os.close(descriptor)
    if len(data) > limit:
        raise RefusalError(Why.TOO_LARGE)
    return data


def write_file(path: Path, content: bytes) -> None:
    """Write a whole new 0600 file beside the path, then rename it over the path."""
    temp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.new")
    descriptor = os.open(
        temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, FILE_MODE
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, FILE_MODE)
        os.chown(temp, *OWNER)
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)
        raise


def ensure_password(directory: Path, check: bool, actions: list[str]) -> str | None:
    """Return the login's password, making it when absent.

    Returns None only in a check run that would make it: the password is never written then.

    Raises:
        RefusalError: the file is a link, not regular, too large or not well formed.
    """
    path = directory / FIRST_FILE_NAME
    raw = read_file(path, PASSWORD_READ_LIMIT)
    if raw is None:
        actions.append("make-password")
        if check:
            return None
        password = secrets.token_urlsafe(PASSWORD_BYTES)
        write_file(path, f"{password}\n".encode("ascii"))
        return password
    text = raw.decode("ascii", errors="replace")
    if PASSWORD_LINE.fullmatch(text) is None:
        raise RefusalError(Why.MALFORMED_FIRST_FILE)
    info = os.lstat(path)
    if _attributes_differ(info) or stat.S_IMODE(info.st_mode) != FILE_MODE:
        actions.append("set-password-attributes")
        if not check:
            os.chmod(path, FILE_MODE)
            os.chown(path, *OWNER)
    return text[:-1]


def ensure_check_value(
    directory: Path, password: str | None, check: bool, actions: list[str]
) -> None:
    """Make the check value when it is absent or is not the one the password makes.

    Raises:
        RefusalError: the file is a link, not regular or too large.
    """
    path = directory / CHECK_FILE_NAME
    raw = read_file(path, CHECK_READ_LIMIT)
    stored = raw.decode("ascii", errors="replace") if raw is not None else None
    if stored is not None and password is not None and CHECK_LINE.fullmatch(stored):
        if matches(password, stored[:-1]):
            info = os.lstat(path)
            if _attributes_differ(info) or stat.S_IMODE(info.st_mode) != FILE_MODE:
                actions.append("set-verifier-attributes")
                if not check:
                    os.chmod(path, FILE_MODE)
                    os.chown(path, *OWNER)
            return
    actions.append("make-verifier" if stored is None else "replace-verifier")
    if check or password is None:
        return
    write_file(path, f"{check_value(password, new_salt())}\n".encode("ascii"))


def run(root: Path, name: str, check: bool) -> list[str]:
    """Make the login's directory, password and check value; return the actions, by name.

    Raises:
        RefusalError: the name is not one short lower-case word, or a file is wrong and is not
            replaced.
    """
    if NAME.fullmatch(name) is None:
        raise RefusalError(Why.NAME)
    actions: list[str] = []
    ensure_directory(root, check, actions, "root")
    directory = root / name
    ensure_directory(directory, check, actions, "directory")
    password = ensure_password(directory, check, actions)
    ensure_check_value(directory, password, check, actions)
    return actions


def main() -> None:
    """The module's entry point."""
    module = AnsibleModule(
        argument_spec={
            "name": {"type": "str", "required": True},
            "root": {"type": "path", "required": True},
        },
        supports_check_mode=True,
    )
    try:
        actions = run(
            Path(str(module.params["root"])), str(module.params["name"]), module.check_mode
        )
    except RefusalError as error:
        module.fail_json(msg=f"database_login_values: {error}")
    except OSError as error:
        module.fail_json(msg=f"database_login_values: a file could not be made ({error.errno})")
    module.exit_json(changed=bool(actions), actions=actions)


if __name__ == "__main__":
    main()
