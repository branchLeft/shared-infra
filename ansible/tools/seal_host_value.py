#!/usr/bin/env python3
"""Seal values to a host's age key, for the owner to send to an agent (the host_age_identity role).

The owner runs one line, with no login:

    python3 -I ansible/tools/seal_host_value.py HOST NAME:ACCESS [NAME:ACCESS ...] [--replace]

HOST is one of ops1, db1, edge1 and app1: the hosts whose playbook runs the role. Nothing else.
The recipient is the committed file ansible/roles/host_age_identity/files/sealed/HOST/recipient.pub
(one line, one age key, one newline). Every item is checked before anything else happens: the host,
each name, each access word, a name given twice, a file that exists without --replace, a
--replace for a file that does not exist, a missing or malformed recipient, and whether `age` runs
in this account. One bad item refuses the whole run before any prompt. Then the owner types `yes`
once, and each value is read in turn. On a terminal each value is one line ended by Enter, typed
with echo off: the line end is dropped and every other byte is kept, spaces included. A paste of
more than one line, or a line of 1024 bytes or more (the terminal's own limit), refuses the run:
nothing is sealed.
When standard input is not a terminal, exactly one value is read whole, every byte kept.
After each value the program says its length, never its text.

Each value is sealed with `age -a` on a pipe: no file is written, on this machine or anywhere else.
Only after every value is sealed does the program print, on standard output, one block per value:

    SEALED HOST NAME ACCESS
    -----BEGIN AGE ENCRYPTED FILE-----
    ...
    -----END AGE ENCRYPTED FILE-----

Everything else goes to standard error. If any value fails, no block is printed at all.

The sealed bytes are one line stating the access word, then the value. Access is a closed list:
`root` (root 0600) or `provisioning-controller` (root, that group, 0640).
`provisioning-controller` is for ops1 only: that group exists only there.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import select
import subprocess  # noqa: S404
import sys
import termios
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final, NamedTuple, Protocol

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
SEALED_ROOT: Final = REPO_ROOT / "ansible" / "roles" / "host_age_identity" / "files" / "sealed"
HOSTS: Final = ("ops1", "db1", "edge1", "app1")
ENVELOPE_PREFIX: Final = "branchleft-sealed-v1 access="
NAME_PATTERN: Final = re.compile(r"[a-z][a-z0-9-]{0,62}")
KEY_PATTERN: Final = re.compile(r"age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}")
RECIPIENT_FILE: Final = "recipient.pub"
BLOCK_WORD: Final = "SEALED"
ARMOR_BEGIN: Final = "-----BEGIN AGE ENCRYPTED FILE-----"
ARMOR_END: Final = "-----END AGE ENCRYPTED FILE-----"
AGE_INSTALL: Final = "brew install age"
# The closed list of who may read a sealed value: owner, group, mode.
ACCESS: Final[dict[str, tuple[str, str, str]]] = {
    "root": ("root", "root", "0600"),
    "provisioning-controller": ("root", "provisioning-controller", "0640"),
}
# The one host that has the provisioning-controller group.
CONTROLLER_HOST: Final = "ops1"
# The longest value taken from a terminal, far above any key or password; a longer one is refused.
LINE_LIMIT: Final = 65536
# A key that is not a character: Backspace, Escape (an arrow key) and the like. A tab is allowed.
CONTROL_PATTERN: Final = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
# How long to wait after a line for more input that a paste would already have sent.
PASTE_WAIT_SECONDS: Final = 0.3

# What termios.tcgetattr gives: six numbers and speeds, then the control characters.
Settings = list[int | list[bytes | int]]


class RefusalError(Exception):
    """A reason to stop, printed as the message; nothing is written."""


class Source(Protocol):
    """A byte stream the value is read from: a terminal, or a pipe."""

    def isatty(self) -> bool:
        """Say whether the stream is a terminal."""
        ...

    def fileno(self) -> int:
        """Return the stream's file descriptor."""
        ...

    def read(self) -> bytes:
        """Read to the end of input."""
        ...


class Item(NamedTuple):
    """One value to seal: its name and its access word."""

    name: str
    access: str


class Sealed(NamedTuple):
    """One sealed value: the item and the armored ciphertext, ending in a newline."""

    item: Item
    armored: bytes


def parse_item(text: str) -> Item:
    """Split one NAME:ACCESS argument. The name and the access are checked later, with the host.

    Raises:
        RefusalError: when the argument has no colon.
    """
    name, separator, access = text.partition(":")
    if not separator:
        message = f"{text!r} must be NAME:ACCESS, for example collector-smtp-password:root"
        raise RefusalError(message)
    return Item(name, access)


def check_name(name: str) -> str:
    """Return the name when it is a plain lowercase word, else refuse.

    Raises:
        RefusalError: when the name is not one.
    """
    if NAME_PATTERN.fullmatch(name) is None:
        message = f"name {name!r} must match [a-z][a-z0-9-]{{0,62}}"
        raise RefusalError(message)
    return name


def check_host(host: str) -> str:
    """Return the host when it is one of the four, else refuse.

    Raises:
        RefusalError: when the host is not on the list.
    """
    if host not in HOSTS:
        message = f"host {host!r} is not one of {list(HOSTS)}"
        raise RefusalError(message)
    return host


def sealed_folder(host: str) -> Path:
    """The folder a host's sealed files and recipient live in: sealed/<host>/."""
    return SEALED_ROOT / host


def check_access(host: str, access: str) -> tuple[str, str, str]:
    """Return the owner, group and mode for a closed access word, else refuse.

    The provisioning-controller word is for the controller host only.

    Raises:
        RefusalError: when the word is not on the list, or is not allowed for this host.
    """
    if access not in ACCESS:
        message = f"access {access!r} is not one of {sorted(ACCESS)}"
        raise RefusalError(message)
    if access == "provisioning-controller" and host != CONTROLLER_HOST:
        message = (
            f"access 'provisioning-controller' is for {CONTROLLER_HOST} only; "
            f"{host} has no such group"
        )
        raise RefusalError(message)
    return ACCESS[access]


def fingerprint(key: str) -> str:
    """The sha256 of a public key's text, for the owner to compare."""
    return hashlib.sha256(key.encode("ascii")).hexdigest()


def read_recipient(path: Path) -> str:
    """Return the key in a recipient file: exactly one age key line and one newline.

    Raises:
        RefusalError: when the file is missing or is not exactly that.
    """
    try:
        raw = path.read_bytes()
    except FileNotFoundError as error:
        message = f"{path} is missing; nothing was read or sealed"
        raise RefusalError(message) from error
    if not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        message = f"{path} is malformed: it must hold one age key line and one newline"
        raise RefusalError(message)
    key = raw[:-1].decode("ascii", errors="replace")
    if KEY_PATTERN.fullmatch(key) is None:
        message = f"{path} is malformed: its line is not an age public key"
        raise RefusalError(message)
    return key


def age_version() -> str:
    """Run `age --version` once and return its first line, or refuse when age does not run.

    Raises:
        RefusalError: when age is missing or exits non-zero.
    """
    try:
        done = subprocess.run(  # noqa: S603
            ["age", "--version"],  # noqa: S607
            check=True,
            capture_output=True,
            text=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError) as error:
        message = (
            "age does not run in this account; nothing was read or sealed. "
            f"Install it with: {AGE_INSTALL}"
        )
        raise RefusalError(message) from error
    lines = done.stdout.strip().splitlines()
    return lines[0] if lines else "version not printed"


def encrypt(plain: bytes, recipient: str) -> bytes:
    """Seal the bytes to the recipient as armored text: they go in on a pipe, the armor comes back.

    Raises:
        RefusalError: when age is not installed.
    """
    try:
        done = subprocess.run(  # noqa: S603
            ["age", "-a", "-r", recipient],  # noqa: S607
            input=plain,
            check=True,
            capture_output=True,
        )
    except FileNotFoundError as error:
        message = f"age is not installed on this machine. Install it with: {AGE_INSTALL}"
        raise RefusalError(message) from error
    return done.stdout


def envelope(access: str, value: bytes) -> bytes:
    """The bytes that are sealed: a line stating the access word, then the value."""
    return f"{ENVELOPE_PREFIX}{access}\n".encode("ascii") + value


def read_line(fd: int) -> bytes:
    """Read one line from a terminal with os.read, a byte at a time, so no buffer holds more.

    Stops at the line end, at end of input, or when the line reaches LINE_LIMIT bytes.
    """
    data = bytearray()
    while len(data) < LINE_LIMIT:
        chunk = os.read(fd, 1)
        if not chunk:
            break
        data += chunk
        if chunk == b"\n":
            break
    return bytes(data)


def more_waiting(fd: int) -> bool:
    """Whether input is already waiting after a line, as a paste of several lines leaves it."""
    ready, _, _ = select.select([fd], [], [], PASTE_WAIT_SECONDS)
    return bool(ready)


def discard_waiting(fd: int) -> None:
    """Throw away input until none has come for PASTE_WAIT_SECONDS: the rest of a refused paste."""
    while more_waiting(fd):
        if not os.read(fd, 4096):
            break


def value_of_line(line: bytes, more: bool) -> bytes:
    """The value one terminal line holds, without its line end.

    Raises:
        RefusalError: for a line that reaches LINE_LIMIT, a line with no Enter at its end, a paste
            (more input already waiting), or a control key among the characters.
    """
    if len(line) >= LINE_LIMIT:
        message = f"the value has {LINE_LIMIT} bytes or more; nothing was sealed"
        raise RefusalError(message)
    if not line.endswith(b"\n"):
        message = "the value must end with Enter; nothing was sealed"
        raise RefusalError(message)
    if more:
        message = "the paste had more than one line; nothing was sealed"
        raise RefusalError(message)
    value = line[:-1]
    if CONTROL_PATTERN.search(value):
        message = (
            "a control key (Backspace, an arrow) is among the characters, and it would be part of "
            "the value; nothing was sealed. Run the program again and paste the value once"
        )
        raise RefusalError(message)
    return value


def key_by_key(saved: Settings) -> Settings:
    """The terminal's settings with echo off and each key delivered at once, not line by line.

    Line by line, a terminal hides the last part of a paste that does not end with Enter, and cuts
    a long line. That hidden part would reach the shell, on the screen, when the program ends.

    Raises:
        RefusalError: for a terminal whose settings do not have the known form.
    """
    quiet = list(saved)
    flags, control = quiet[3], quiet[6]
    if not isinstance(flags, int) or not isinstance(control, list):
        message = "this terminal gives settings the program does not know; nothing was sealed"
        raise RefusalError(message)
    quiet[3] = flags & ~(termios.ECHO | termios.ICANON)
    control = list(control)
    control[termios.VMIN], control[termios.VTIME] = 1, 0
    quiet[6] = control
    return quiet


def read_value(stdin: Source, prompt: Callable[[], None]) -> bytes:
    """Read one value: on a terminal one line without its line end, typed with echo off.

    Echo goes off before the prompt is printed and comes back whatever happens. A refusal first
    throws away the waiting input, while echo is still off, and the settings come back with a flush
    (TCSAFLUSH), so no part of a secret is shown or reaches the shell.
    Not a terminal: the prompt is printed and the whole input is read, every byte kept.

    Raises:
        RefusalError: for what `value_of_line` refuses.
    """
    if not stdin.isatty():
        prompt()
        return stdin.read()
    fd = stdin.fileno()
    saved = termios.tcgetattr(fd)
    termios.tcsetattr(fd, termios.TCSAFLUSH, key_by_key(saved))
    try:
        prompt()
        return value_of_line(read_line(fd), more_waiting(fd))
    except RefusalError:
        discard_waiting(fd)
        raise
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, saved)


def check_items(host: str, items: Sequence[Item], folder: Path, replace: bool) -> None:
    """Refuse the whole run for the first item that is not right. Nothing is read before this.

    Raises:
        RefusalError: for a bad host, name or access, a name given twice, an existing file without
            --replace, or a --replace for a file that does not exist.
    """
    check_host(host)
    seen: set[str] = set()
    for item in items:
        check_name(item.name)
        check_access(host, item.access)
        if item.name in seen:
            message = f"the name {item.name!r} is given twice; nothing was read or sealed"
            raise RefusalError(message)
        seen.add(item.name)
        exists = (folder / f"{item.name}.age").exists()
        if exists and not replace:
            message = (
                f"{item.name}.age already exists; nothing was sealed and the old value is kept. To "
                "replace it on purpose add --replace (rotate the credential at its source first; "
                "old file stays in git history)"
            )
            raise RefusalError(message)
        if not exists and replace:
            message = f"nothing to replace: {item.name}.age does not exist; run without --replace"
            raise RefusalError(message)


def run(  # noqa: PLR0913
    host: str,
    items: Sequence[Item],
    read: Callable[[Item], bytes],
    confirm: Callable[[], bool],
    *,
    replace: bool = False,
    sealed_dir: Path | None = None,
    version: Callable[[], str] = age_version,
    encrypt: Callable[[bytes, str], bytes] = encrypt,
    say: Callable[[str], None] = print,
) -> list[Sealed]:
    """Seal every value and return them in order. Nothing is written.

    Raises:
        RefusalError: before any prompt for a bad item, a missing recipient, or an age that does not
            run; after the owner's yes, for an empty or blank value, or when age is missing.
    """
    check_host(host)
    folder = sealed_dir if sealed_dir is not None else sealed_folder(host)
    check_items(host, items, folder, replace)
    recipient = read_recipient(folder / RECIPIENT_FILE)
    tool = version()
    names = ", ".join(f"{item.name} ({item.access})" for item in items)
    say(
        f"host: {host}\nkey: {recipient}\nkey sha256: {fingerprint(recipient)}\n"
        f"age: {tool}\nvalues, in order: {names}"
    )
    if not confirm():
        message = "not confirmed; no value was read and nothing was sealed"
        raise RefusalError(message)
    sealed: list[Sealed] = []
    for item in items:
        value = read(item)
        if not value:
            message = f"the value for {item.name} is empty; nothing was sealed"
            raise RefusalError(message)
        if not value.strip():
            message = (
                f"the value for {item.name} is blank (only spaces or line breaks); nothing was "
                "sealed. Type the value on one line, then press Enter"
            )
            raise RefusalError(message)
        armored = encrypt(envelope(item.access, value), recipient)
        if not armored.endswith(b"\n"):
            armored += b"\n"
        sealed.append(Sealed(item, armored))
    return sealed


def render(host: str, sealed: Sequence[Sealed]) -> str:
    """The standard output: one block per value, each opened by its SEALED header line."""
    return "".join(
        f"{BLOCK_WORD} {host} {entry.item.name} {entry.item.access}\n"
        f"{entry.armored.decode('ascii')}"
        for entry in sealed
    )


def explain_failure(error: subprocess.CalledProcessError) -> str:
    """A message for a failed tool: its name and status only, never its output or arguments."""
    tool = error.cmd[0] if error.cmd else "a tool"
    return f"REFUSED: {tool} failed with status {error.returncode}; nothing was written"


def check_pipe_count(items: Sequence[Item], terminal: bool) -> None:
    """Refuse more than one value when standard input is not a terminal: a pipe cannot split them.

    Raises:
        RefusalError: when there are several values and no terminal.
    """
    if len(items) > 1 and not terminal:
        message = "more than one value needs a terminal, so nothing was read or sealed"
        raise RefusalError(message)


def main(argv: Sequence[str] | None = None) -> int:
    """Seal the values read from the terminal. Return the exit status."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    parser.add_argument("host", choices=HOSTS)
    parser.add_argument("items", nargs="+", metavar="NAME:ACCESS")
    parser.add_argument("--replace", action="store_true", help="replace existing sealed files")
    args = parser.parse_args(argv)

    def confirm() -> bool:
        sys.stderr.write(
            f"Type yes to seal {len(args.items)} value(s) to {args.host}'s key (else stop): "
        )
        sys.stderr.flush()
        if sys.stdin.isatty():
            return read_line(sys.stdin.fileno()).strip() == b"yes"
        return sys.stdin.buffer.readline().strip() == b"yes"

    def read(item: Item) -> bytes:
        def prompt() -> None:
            sys.stderr.write(
                f"Type or paste the value for {item.name} ({item.access}), then press Enter "
                "(nothing is echoed):\n"
            )
            sys.stderr.flush()

        value = read_value(sys.stdin.buffer, prompt)
        sys.stderr.write(
            f"{item.name}: {len(value.decode('utf-8', errors='replace'))} characters read\n"
        )
        sys.stderr.flush()
        return value

    try:
        items = [parse_item(text) for text in args.items]
        check_pipe_count(items, sys.stdin.isatty())
        sealed = run(
            args.host,
            items,
            read,
            confirm,
            replace=args.replace,
            say=lambda text: print(text, file=sys.stderr),
        )
    except RefusalError as refusal:
        print(f"REFUSED: {refusal}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as error:
        print(explain_failure(error), file=sys.stderr)
        return 3
    sys.stdout.write(render(args.host, sealed))
    print(
        "Copy the whole text from the first SEALED line to the last END line into the card.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
