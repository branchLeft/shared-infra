#!/usr/bin/python
"""Make, remove and check the mail collector's input file, returning no value.

The collector reads its submission password and its dead-man's-switch URL from one file,
credentials.env. Two sealed files, each root's and mode 0600, hold those values, opened on the
host by host_age_identity before this module runs. This module makes credentials.env from them
when a host is listed, removes it when no host is listed and the file is exactly the one the two
sealed files would make now, and reads the result with the same checks as before. It reports what
is wrong as fixed codes. It never returns, prints or logs a line, a value, a digest or a key's text
beyond the names of the keys the collector itself defines, so the task that calls it can be shown
although the files hold secrets.

Codes are held or problems. A held code writes nothing and removes nothing, and leaves the file as
it is. By itself a held code stops nothing. A file that names no host is held too
(`no-host-named`): the collector role holds the collector off when no host is listed, and its
unit has a condition on the file, so nothing pages. A problem stops the run.

Nothing sealed is opened in a plan (check mode). A plan reports what an apply would do where that
is known, and where the apply decides, it says so and refuses nothing.
"""

import contextlib
import errno
import os
import re
import secrets
import stat
from dataclasses import dataclass, field

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: mail_collector_inputs_check
short_description: Make, remove and check the mail collector's input file, returning no value
description:
  - With a host listed in I(declared_hosts), it reads the two sealed files named by
    I(sealed_password_path) and I(sealed_url_path), and writes I(credentials_path) from them. A
    sealed file that is missing or bad is held, so nothing is written. An existing file that holds a
    drain token line, or any content this module does not write, is held and never replaced.
  - With no host listed, it removes I(credentials_path) only when it is byte for byte the file the
    two sealed files would make now, and no descriptor is in I(descriptor_dir). Anything else is
    held or left alone.
  - In check mode it reads no sealed file and writes or removes nothing. Where the apply decides
    the removal, the plan says so and refuses nothing.
  - Then it checks I(credentials_path). It refuses a file that is not a regular file owned by root
    with mode 0600, in a directory that root owns and nobody else can write. It requires the keys
    the collector needs, each with a safe shape, and the URL to be a Healthchecks ping address.
  - Holds a file that is present while no host is named, because a collector with an empty drain
    list withholds every heartbeat ping and so pages. A host is named when I(descriptor_dir) holds
    a descriptor file or when I(declared_hosts) is above zero.
  - An absent file is reported as I(present=false) with no problem.
version_added: "1.0.0"
author:
  - branchLeft
options:
  credentials_path:
    description: Absolute path of the file the module writes, removes and then checks.
    type: path
    required: true
  descriptor_dir:
    description: Absolute path of the directory of descriptor files the collector drains from.
    type: path
    required: true
  sealed_password_path:
    description: Absolute path of the sealed file that holds the submission password.
    type: path
    required: true
  sealed_url_path:
    description: Absolute path of the sealed file that holds the dead-man's-switch URL.
    type: path
    required: true
  smtp_user:
    description: The submission user, a constant of the role. Public.
    type: str
    required: true
  declared_hosts:
    description: How many hosts the owner has listed for the collector to drain, a count only.
    type: int
    default: 0
  sealed_ok:
    description:
      - The names of the sealed values the host accepted in this run, nothing else. A name is
        the file's name, never its value.
    type: list
    elements: str
    default: []
  sealed_judged:
    description:
      - True only after the host really judged the sealed values in this run. False, the
        default, holds every value.
    type: bool
    default: false
attributes:
  check_mode:
    support: full
    description: In check mode no sealed file is read and nothing is written or removed.
  diff_mode:
    support: none
    description: The files hold secrets, so no diff is shown.
"""

EXAMPLES = r"""
- name: Make, remove and check the collector's inputs
  mail_collector_inputs_check:
    credentials_path: /etc/branchleft/mail-collector/credentials.env
    descriptor_dir: /etc/branchleft/mail-collector/descriptors
    sealed_password_path: /etc/branchleft/sealed/collector-smtp-password
    sealed_url_path: /etc/branchleft/sealed/collector-heartbeat-url
    smtp_user: collector@example.invalid
    declared_hosts: 1
  register: mail_collector_inputs_result
  no_log: true
  diff: false
"""

RETURN = r"""
present:
  description: Whether the input file exists after the action, or would exist in a plan.
  returned: success
  type: bool
action:
  description: What the module did or would do, as one fixed code.
  returned: success
  type: str
held:
  description: >-
    Fixed codes for a sealed file, or for the input file. Nothing is written or removed for them,
    and by itself a held code stops nothing.
  returned: success
  type: list
  elements: str
problems:
  description: Fixed codes that stop the run, each with a key name, a file's name or a line number.
  returned: success
  type: list
  elements: str
descriptor_count:
  description: How many descriptor files the directory holds.
  returned: success
  type: int
"""

ROOT = 0
FILE_MODE = 0o600
GROUP_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH
DRAIN_KEY = "COLLECTOR_DRAIN_TOKEN"
HEARTBEAT_URL = "COLLECTOR_HEARTBEAT_URL"
SMTP_USER_KEY = "COLLECTOR_SMTP_USER"
SMTP_PASS_KEY = "COLLECTOR_SMTP_PASS"  # noqa: S105 (the name of a key, not a secret)
# The keys the collector cannot run without. The drain token is optional: a line that is there is
# shape-checked, and no line is needed.
REQUIRED_KEYS = (HEARTBEAT_URL, SMTP_USER_KEY, SMTP_PASS_KEY)
# The order the file is written in.
WRITTEN_KEYS = (HEARTBEAT_URL, SMTP_PASS_KEY, SMTP_USER_KEY)
SEALED_PASSWORD = "collector-smtp-password"  # noqa: S105 (a file name)
SEALED_URL = "collector-heartbeat-url"
MIN_TOKEN_LENGTH = 32
LINE = re.compile(r"(?P<key>[A-Z][A-Z0-9_]*)=(?P<value>.*)\Z")
COLLECTOR_KEY = re.compile(r"COLLECTOR_[A-Z0-9_]+\Z")
# No whitespace, control character, quote, backslash, dollar sign or backtick: the runtime and
# Compose read an environment file differently on exactly those, so the owner avoids them.
VALUE_SHAPE = re.compile(r"[^\s\x00-\x1f\x7f\"'\\$`]+\Z")
TOKEN_SHAPE = re.compile(r"[A-Za-z0-9._~+/=-]+\Z")
# https://hc-ping.com/<uuid>, or https://hc-ping.com/<ping-key>/<slug>, and nothing after. The
# suffixes that report a start, a failure or a log line, or an exit status, are not the plain ping.
PING_URL = re.compile(
    r"https://hc-ping\.com/(?P<first>[A-Za-z0-9_-]{1,64})(?:/(?P<slug>[A-Za-z0-9_-]{1,64}))?\Z"
)
UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
SIGNAL_SUFFIXES = frozenset({"start", "fail", "log"})
DESCRIPTOR_SUFFIX = ".json"

E_FILE = "file-mode"
E_DIRECTORY = "directory-mode"
E_READ = "file-unreadable"
E_LINE = "line-shape"
E_UNKNOWN = "unknown-key"
E_DUPLICATE = "duplicate-key"
E_MISSING = "missing-key"
E_VALUE = "value-shape"
E_URL = "heartbeat-url-shape"
E_SHORT = "drain-token-short"
# A kept file that names no host. It is held, never a problem: nothing is written or removed,
# and the collector role holds the collector off with no host listed, so the play goes on.
E_NO_HOST = "no-host-named"
E_DESCRIPTORS = "descriptor-dir"
E_SEALED_MISSING = "sealed-missing"
E_SEALED_FILE = "sealed-file"
E_SEALED_VALUE = "sealed-value"
E_CREDENTIALS_NOT_PLACED = "credentials-not-placed"
# Held for the input file itself: it is not the file this role makes, a person looks at it.
E_DRAIN_LINE = "drain-token-line"
E_NOT_OURS = "not-ours"
E_IN_USE = "descriptor-in-use"
E_NOT_JUDGED = "sealed-not-judged"
E_REFUSED = "sealed-refused"
# The codes that hold: nothing is written or removed. A held code alone stops nothing. The check
# of the file adds E_NO_HOST to the held codes by itself.
HELD_CODES = frozenset(
    {
        E_SEALED_MISSING,
        E_SEALED_FILE,
        E_SEALED_VALUE,
        E_DRAIN_LINE,
        E_NOT_OURS,
        E_IN_USE,
        E_NOT_JUDGED,
        E_REFUSED,
    }
)

ACTION_NONE = "none"
ACTION_UNCHANGED = "unchanged"
ACTION_WRITTEN = "written"
ACTION_WOULD_WRITE = "would-write"
ACTION_REMOVED = "removed"
ACTION_UNKNOWN_REMOVAL = "unknown-removal-in-plan"
ACTION_NOT_OPENED = "not-opened-in-plan"
ACTION_UNKNOWN = "unknown-in-plan"


@dataclass
class Result:
    """What the check found. Codes only: nothing in it comes from a value."""

    present: bool = False
    problems: list[str] = field(default_factory=list)
    held: list[str] = field(default_factory=list)
    descriptor_count: int = 0
    action: str = ACTION_NONE


def directory_problem(path: str, owner_uid: int, owner_gid: int) -> bool:
    """Return True when the directory is not a real directory the owner holds alone."""
    try:
        info = os.lstat(path)
    except OSError:
        return True
    return (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != owner_uid
        or info.st_gid != owner_gid
        or bool(info.st_mode & GROUP_OTHER_WRITE)
    )


def placed_by_owner(info: os.stat_result, owner_uid: int, owner_gid: int) -> bool:
    """Return True for a plain file with one name, the owner's, with mode 0600."""
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == owner_uid
        and info.st_gid == owner_gid
        and stat.S_IMODE(info.st_mode) == FILE_MODE
        and info.st_nlink == 1
    )


def read_placed(path: str, owner_uid: int, owner_gid: int) -> bytes | None:
    """Return the file's bytes, or None when it is not the file the owner must have placed.

    The file is opened without following a link and without blocking, and the descriptor, not
    the name, is inspected before a byte is read, so a swap between the two steps changes
    nothing and a file with the wrong owner or mode is never read.

    Raises:
        OSError: The file exists and cannot be opened or inspected.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            return None
        raise
    try:
        info = os.fstat(descriptor)
    except OSError:
        os.close(descriptor)
        raise
    if not placed_by_owner(info, owner_uid, owner_gid):
        os.close(descriptor)
        return None
    with os.fdopen(descriptor, "rb") as handle:
        return handle.read()


def read_lines(path: str, owner_uid: int, owner_gid: int) -> list[str] | None:
    """Return the file's lines, or None when it is not the file the owner must have placed."""
    data = read_placed(path, owner_uid, owner_gid)
    if data is None:
        return None
    return data.decode("utf-8", errors="replace").splitlines()


def parse(lines: list[str], problems: list[str]) -> dict[str, str]:
    """Return the key and value of each line, recording the lines that are not one.

    A blank line and a line that starts with a hash are skipped. A malformed line is
    reported by its number, never by its text.
    """
    found: dict[str, str] = {}
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = LINE.fullmatch(line)
        if match is None:
            problems.append(f"{E_LINE}:{number}")
            continue
        key = match.group("key")
        if COLLECTOR_KEY.fullmatch(key) is None:
            problems.append(f"{E_UNKNOWN}:{number}")
            continue
        if key in found:
            problems.append(f"{E_DUPLICATE}:{key}")
            continue
        found[key] = match.group("value")
    return found


def is_plain_ping(url: str) -> bool:
    """Return True for a Healthchecks ping address that is not a start, fail or log signal."""
    match = PING_URL.fullmatch(url)
    if match is None:
        return False
    slug = match.group("slug")
    if UUID.fullmatch(match.group("first")) is not None:
        return slug is None
    return slug is not None and slug not in SIGNAL_SUFFIXES and not slug.isdigit()


def check_values(found: dict[str, str], problems: list[str]) -> None:
    """Record what is wrong with the keys the collector cannot run without, and the drain token."""
    for key in REQUIRED_KEYS:
        value = found.get(key, "")
        if not value:
            problems.append(f"{E_MISSING}:{key}")
        elif VALUE_SHAPE.fullmatch(value) is None:
            problems.append(f"{E_VALUE}:{key}")
    if DRAIN_KEY in found:
        token = found[DRAIN_KEY]
        if VALUE_SHAPE.fullmatch(token) is None:
            problems.append(f"{E_VALUE}:{DRAIN_KEY}")
        elif TOKEN_SHAPE.fullmatch(token) is None:
            problems.append(f"{E_VALUE}:{DRAIN_KEY}")
        elif len(token) < MIN_TOKEN_LENGTH:
            problems.append(E_SHORT)
    url = found.get(HEARTBEAT_URL, "")
    if url and not is_plain_ping(url):
        problems.append(E_URL)


def count_descriptors(directory: str) -> int | None:
    """Count the plain ``.json`` files in the directory, or None when it cannot be listed."""
    try:
        entries = list(os.scandir(directory))
    except OSError:
        return None
    return sum(
        1
        for entry in entries
        if entry.name.endswith(DESCRIPTOR_SUFFIX) and entry.is_file(follow_symlinks=False)
    )


def sealed_text(data: bytes) -> str | None:
    """Return the value in a sealed file: one line end taken off, and exactly one line left.

    Returns None for a file that is not UTF-8, is empty, or holds more than one line.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.endswith("\n"):
        text = text[:-1]
    if not text or "\n" in text:
        return None
    return text


def read_sealed(
    name: str, path: str, owner_uid: int, owner_gid: int, codes: list[str]
) -> str | None:
    """Return the one-line value of a sealed file, or record a code by the file's name."""
    try:
        data = read_placed(path, owner_uid, owner_gid)
    except OSError:
        data = None
    if data is None:
        codes.append(f"{E_SEALED_FILE}:{name}")
        return None
    text = sealed_text(data)
    if text is None:
        codes.append(f"{E_SEALED_VALUE}:{name}")
    return text


def wanted_content(
    sealed_password_path: str,
    sealed_url_path: str,
    *,
    smtp_user: str,
    owner_uid: int = ROOT,
    owner_gid: int = ROOT,
) -> tuple[bytes | None, list[str]]:
    """Return the bytes the two sealed files make, or None with the codes that stop them.

    This is the one function that says what credentials.env should hold. Writing and removing
    both use it, so the two cannot disagree.

    Raises:
        Nothing: an unreadable sealed file is a code, never an exception.
    """
    codes: list[str] = []
    if VALUE_SHAPE.fullmatch(smtp_user) is None:
        codes.append(f"{E_VALUE}:{SMTP_USER_KEY}")
    password = read_sealed(SEALED_PASSWORD, sealed_password_path, owner_uid, owner_gid, codes)
    url = read_sealed(SEALED_URL, sealed_url_path, owner_uid, owner_gid, codes)
    if password is not None and VALUE_SHAPE.fullmatch(password) is None:
        codes.append(f"{E_SEALED_VALUE}:{SEALED_PASSWORD}")
    if url is not None and not is_plain_ping(url):
        codes.append(f"{E_SEALED_VALUE}:{SEALED_URL}")
    if codes or password is None or url is None:
        return None, codes
    values = {HEARTBEAT_URL: url, SMTP_PASS_KEY: password, SMTP_USER_KEY: smtp_user}
    content = "".join(f"{key}={values[key]}\n" for key in WRITTEN_KEYS).encode("utf-8")
    return content, []


def has_drain_line(data: bytes) -> bool:
    """Return True when the file holds a drain token line, whatever its value."""
    text = data.decode("utf-8", errors="replace")
    return any(line.strip().startswith(f"{DRAIN_KEY}=") for line in text.splitlines())


def is_ours(data: bytes) -> bool:
    """Return True for a file of exactly the three keys this module writes, one line each."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    lines = text.splitlines()
    keys = {line.partition("=")[0] for line in lines}
    return len(lines) == len(WRITTEN_KEYS) and keys == set(WRITTEN_KEYS)


def write_replacing(path: str, content: bytes) -> None:
    """Write the file by a rename: a temporary file in the same directory, then replace.

    The temporary file is made with the owner's mode from its first byte, synced, and only then
    renamed over the path, so a reader sees the old file or the new one, never a part of either.

    Raises:
        OSError: The file cannot be written or renamed.
    """
    directory = os.path.dirname(path)
    temporary = os.path.join(directory, f".{os.path.basename(path)}.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(temporary, flags, FILE_MODE)
    try:
        os.fchmod(descriptor, FILE_MODE)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise
    directory_descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(directory_descriptor)
    finally:
        os.close(directory_descriptor)


def make_credentials(
    credentials_path: str,
    sealed_password_path: str,
    sealed_url_path: str,
    *,
    smtp_user: str,
    check_mode: bool,
    owner_uid: int = ROOT,
    owner_gid: int = ROOT,
) -> tuple[str, list[str]]:
    """Make the input file from the two sealed files, and return an action and codes.

    Nothing is opened in check mode. With a sealed file missing or bad the codes are held and
    nothing is written. An existing file is replaced only when it is one of this module's own
    files (the three keys, with other values): one with a drain token line, or with any other
    content, is held and left untouched.

    Raises:
        OSError: The file cannot be written.
    """
    sealed = ((SEALED_PASSWORD, sealed_password_path), (SEALED_URL, sealed_url_path))
    missing = [name for name, path in sealed if not os.path.lexists(path)]
    if missing:
        if len(missing) == len(sealed) and os.path.lexists(credentials_path):
            return ACTION_NONE, []
        if check_mode:
            return ACTION_NOT_OPENED, []
        return ACTION_NONE, [f"{E_SEALED_MISSING}:{','.join(missing)}"]
    if check_mode:
        if os.path.lexists(credentials_path):
            return ACTION_UNKNOWN, []
        return ACTION_WOULD_WRITE, []
    codes: list[str] = []
    existing: bytes | None = None
    if os.path.lexists(credentials_path):
        try:
            existing = read_placed(credentials_path, owner_uid, owner_gid)
        except OSError:
            existing = None
        if existing is None:
            codes.append(E_CREDENTIALS_NOT_PLACED)
    if directory_problem(os.path.dirname(credentials_path), owner_uid, owner_gid):
        codes.append(E_DIRECTORY)
    content, sealed_codes = wanted_content(
        sealed_password_path,
        sealed_url_path,
        smtp_user=smtp_user,
        owner_uid=owner_uid,
        owner_gid=owner_gid,
    )
    codes.extend(sealed_codes)
    if codes or content is None:
        return ACTION_NONE, codes
    if existing == content:
        return ACTION_UNCHANGED, []
    if existing is not None:
        if has_drain_line(existing):
            return ACTION_NONE, [E_DRAIN_LINE]
        if not is_ours(existing):
            return ACTION_NONE, [E_NOT_OURS]
    write_replacing(credentials_path, content)
    return ACTION_WRITTEN, []


def remove_credentials(
    credentials_path: str,
    sealed_password_path: str,
    sealed_url_path: str,
    descriptor_dir: str,
    *,
    smtp_user: str,
    check_mode: bool,
    owner_uid: int = ROOT,
    owner_gid: int = ROOT,
) -> tuple[str, list[str]]:
    """Remove the input file when no host is listed and the sealed files make exactly its content.

    The file is removed only when both sealed files are there and read cleanly, the file is a plain
    file of the owner's, byte for byte the wanted content, and no descriptor is in the directory: a
    descriptor means a collector in use. Anything else removes nothing and is reported by a code.
    In a plan no sealed file is opened, and the apply decides.

    Raises:
        OSError: The file cannot be removed.
    """
    if not (os.path.lexists(sealed_password_path) and os.path.lexists(sealed_url_path)):
        return ACTION_NONE, []
    try:
        info = os.lstat(credentials_path)
    except FileNotFoundError:
        return ACTION_NONE, []
    if not placed_by_owner(info, owner_uid, owner_gid):
        return ACTION_NONE, []
    if check_mode:
        return ACTION_UNKNOWN_REMOVAL, []
    content, codes = wanted_content(
        sealed_password_path,
        sealed_url_path,
        smtp_user=smtp_user,
        owner_uid=owner_uid,
        owner_gid=owner_gid,
    )
    if content is None:
        return ACTION_NONE, codes
    existing = read_placed(credentials_path, owner_uid, owner_gid)
    if existing is None:
        return ACTION_NONE, [E_CREDENTIALS_NOT_PLACED]
    if existing != content:
        return ACTION_NONE, [E_DRAIN_LINE if has_drain_line(existing) else E_NOT_OURS]
    if count_descriptors(descriptor_dir) != 0:
        return ACTION_NONE, [E_IN_USE]
    os.unlink(credentials_path)
    return ACTION_REMOVED, []


def check_inputs(
    credentials_path: str,
    descriptor_dir: str,
    *,
    declared_hosts: int = 0,
    owner_uid: int = ROOT,
    owner_gid: int = ROOT,
) -> Result:
    """Check the input file and the descriptor directory, and return codes only."""
    result = Result()
    if not os.path.lexists(credentials_path):
        return result
    result.present = True
    if directory_problem(os.path.dirname(credentials_path), owner_uid, owner_gid):
        result.problems.append(E_DIRECTORY)
    try:
        lines = read_lines(credentials_path, owner_uid, owner_gid)
    except OSError:
        result.problems.append(E_READ)
        return result
    if lines is None:
        result.problems.append(E_FILE)
        return result
    found = parse(lines, result.problems)
    check_values(found, result.problems)
    count = count_descriptors(descriptor_dir)
    if count is None:
        result.problems.append(E_DESCRIPTORS)
    else:
        result.descriptor_count = count
        if HEARTBEAT_URL in found and count == 0 and declared_hosts <= 0:
            result.held.append(E_NO_HOST)
    return result


def judged_gate(sealed_ok: frozenset[str], judged: bool) -> list[str]:
    """Return the held codes for the sealed values this run did not accept. Names only."""
    if not judged:
        return [E_NOT_JUDGED]
    return [
        f"{E_REFUSED}:{name}" for name in (SEALED_PASSWORD, SEALED_URL) if name not in sealed_ok
    ]


def inspect_inputs(
    credentials_path: str,
    descriptor_dir: str,
    sealed_password_path: str,
    sealed_url_path: str,
    *,
    smtp_user: str,
    declared_hosts: int = 0,
    check_mode: bool = False,
    owner_uid: int = ROOT,
    owner_gid: int = ROOT,
    sealed_ok: frozenset[str],
    judged: bool,
) -> Result:
    """Make or remove the input file, then check it. Codes only, no value.

    In a real run every sealed value must have been judged and accepted by the host
    (`sealed_ok`, names only). A value that was not is held, and no sealed file is opened for it.
    With no host listed and no input file there is nothing to hold, so the run stays silent.
    """
    gate = [] if check_mode else judged_gate(sealed_ok, judged)
    if gate:
        if declared_hosts <= 0 and not os.path.lexists(credentials_path):
            return Result()
        result = check_inputs(
            credentials_path,
            descriptor_dir,
            declared_hosts=declared_hosts,
            owner_uid=owner_uid,
            owner_gid=owner_gid,
        )
        result.action = ACTION_NONE
        result.held = list(dict.fromkeys(gate + result.held))
        return result
    action = ACTION_NONE
    codes: list[str] = []
    if declared_hosts > 0:
        action, codes = make_credentials(
            credentials_path,
            sealed_password_path,
            sealed_url_path,
            smtp_user=smtp_user,
            check_mode=check_mode,
            owner_uid=owner_uid,
            owner_gid=owner_gid,
        )
    else:
        action, codes = remove_credentials(
            credentials_path,
            sealed_password_path,
            sealed_url_path,
            descriptor_dir,
            smtp_user=smtp_user,
            check_mode=check_mode,
            owner_uid=owner_uid,
            owner_gid=owner_gid,
        )
    held = [code for code in codes if code.split(":", 1)[0] in HELD_CODES]
    problems = [code for code in codes if code not in held]
    if action == ACTION_UNKNOWN_REMOVAL:
        # The apply decides the removal, so this plan refuses nothing about the file.
        result = Result(present=True, descriptor_count=count_descriptors(descriptor_dir) or 0)
    elif action == ACTION_REMOVED:
        result = Result(present=False)
    else:
        result = check_inputs(
            credentials_path,
            descriptor_dir,
            declared_hosts=declared_hosts,
            owner_uid=owner_uid,
            owner_gid=owner_gid,
        )
    result.action = action
    result.held = list(dict.fromkeys(held + result.held))
    result.problems = list(dict.fromkeys(problems + result.problems))
    return result


def main() -> None:
    """Run as an Ansible module."""
    module = AnsibleModule(
        argument_spec={
            "credentials_path": {"type": "path", "required": True},
            "descriptor_dir": {"type": "path", "required": True},
            "sealed_password_path": {"type": "path", "required": True},
            "sealed_url_path": {"type": "path", "required": True},
            "smtp_user": {"type": "str", "required": True, "no_log": False},
            "declared_hosts": {"type": "int", "default": 0},
            "sealed_ok": {"type": "list", "elements": "str", "default": []},
            "sealed_judged": {"type": "bool", "default": False},
        },
        supports_check_mode=True,
    )
    paths = [
        str(module.params[name])
        for name in (
            "credentials_path",
            "descriptor_dir",
            "sealed_password_path",
            "sealed_url_path",
        )
    ]
    if not all(os.path.isabs(path) for path in paths):
        module.fail_json(msg="mail_collector_inputs_check: all paths must be absolute")
    try:
        result = inspect_inputs(
            paths[0],
            paths[1],
            paths[2],
            paths[3],
            smtp_user=str(module.params["smtp_user"]),
            declared_hosts=int(module.params["declared_hosts"]),
            check_mode=bool(module.check_mode),
            sealed_ok=frozenset(str(name) for name in module.params["sealed_ok"]),
            judged=bool(module.params["sealed_judged"]),
        )
    except OSError as error:
        # The errno name only: a fixed code finds the cause without naming a line.
        name = errno.errorcode.get(error.errno or 0, "UNKNOWN")
        module.fail_json(msg=f"mail_collector_inputs_check: io {name}")
    module.exit_json(
        changed=result.action in (ACTION_WRITTEN, ACTION_WOULD_WRITE, ACTION_REMOVED),
        present=result.present,
        action=result.action,
        held=result.held,
        problems=result.problems,
        descriptor_count=result.descriptor_count,
    )


if __name__ == "__main__":
    main()
