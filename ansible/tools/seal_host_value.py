#!/usr/bin/env python3
"""Seal one value to ops1's age key, for the owner to commit under the host_age_identity role.

The owner runs one line:

    python3 ansible/tools/seal_host_value.py NAME ACCESS [--replace]

The recipient is never typed or pasted. The program takes it from the NEWEST successful run of
host-look.yml on main (a dispatch) whose log has the line for host ops1 and the check host-age-key.
If that run does not hold exactly one well-formed key it refuses; it never falls back to an older
run. It shows the host, the run's link and time and the key's fingerprint, and reads the value only
after the owner types yes. The value is read with echo off, up to Ctrl-D; every byte is kept. It
lives in memory and goes to age on a pipe: no file on this machine ever holds it, and it is in no
argument, log or message.

The sealed bytes are one line stating the access word, then the value. The role refuses a file whose
word differs from its entry's. Access is a closed list: `root` (root 0600) or
`provisioning-controller` (root, that group, 0640).

A sealed file is never overwritten. `--replace` replaces one on purpose and says what it replaced.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess  # noqa: S404
import sys
import termios
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final, NamedTuple, Protocol

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
SEALED_DIR: Final = (
    REPO_ROOT / "ansible" / "roles" / "host_age_identity" / "files" / "sealed" / "ops1"
)
REPO: Final = "branchLeft/shared-infra"
HOST: Final = "ops1"
CHECK: Final = "host-age-key"
WORKFLOW: Final = "host-look.yml"
BRANCH: Final = "main"
EVENT: Final = "workflow_dispatch"
RUN_LIMIT: Final = "30"
HEADER_LINE: Final = f"host-look host={HOST} check={CHECK} exit=0"
STATUS_FIELD: Final = "host_age_public_status: "
KEY_FIELD: Final = "host_age_public_key: "
ENVELOPE_PREFIX: Final = "branchleft-sealed-v1 access="
NAME_PATTERN: Final = re.compile(r"[a-z][a-z0-9-]{0,62}")
KEY_PATTERN: Final = re.compile(r"age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}")
# One log line: an optional `job<TAB>step<TAB>` (gh run view), a BOM maybe, a timestamp, the text.
LOG_LINE: Final = re.compile(
    r"(?:[^\t]*\t[^\t]*\t)?\ufeff?\d{4}-\d\d-\d\dT[\d:.]+Z (?P<text>.*)", re.DOTALL
)
# The closed list of who may read a sealed value: owner, group, mode.
ACCESS: Final[dict[str, tuple[str, str, str]]] = {
    "root": ("root", "root", "0600"),
    "provisioning-controller": ("root", "provisioning-controller", "0640"),
}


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


class Look(NamedTuple):
    """The run a key came from: its link, its time and the key."""

    url: str
    key: str
    created: str


def check_name(name: str) -> str:
    """Return the name when it is a plain lowercase word, else refuse.

    Raises:
        RefusalError: when the name is not one.
    """
    if NAME_PATTERN.fullmatch(name) is None:
        message = f"name {name!r} must match [a-z][a-z0-9-]{{0,62}}"
        raise RefusalError(message)
    return name


def check_access(access: str) -> tuple[str, str, str]:
    """Return the owner, group and mode for a closed access word, else refuse.

    Raises:
        RefusalError: when the word is not on the list.
    """
    if access not in ACCESS:
        message = f"access {access!r} is not one of {sorted(ACCESS)}"
        raise RefusalError(message)
    return ACCESS[access]


def log_texts(log: str) -> list[str]:
    """The text of each log line, without its job, step and timestamp prefix."""
    texts: list[str] = []
    for raw in log.splitlines():
        found = LOG_LINE.fullmatch(raw.rstrip("\r"))
        if found:
            texts.append(found["text"].rstrip())
    return texts


def keys_after_header(log: str) -> list[str] | None:
    """The well-formed keys printed after the ops1 host-age-key header, or None without a header.

    Raises:
        RefusalError: when the log holds the header more than once.
    """
    texts = log_texts(log)
    starts = [i for i, text in enumerate(texts) if text == HEADER_LINE]
    if not starts:
        return None
    if len(starts) > 1:
        message = f"the log holds the line {HEADER_LINE!r} {len(starts)} times"
        raise RefusalError(message)
    keys: list[str] = []
    ok = False
    for text in texts[starts[0] + 1 :]:
        if text.startswith(STATUS_FIELD):
            ok = text.removeprefix(STATUS_FIELD) == "ok"
        elif ok and text.startswith(KEY_FIELD):
            candidate = text.removeprefix(KEY_FIELD)
            if KEY_PATTERN.fullmatch(candidate):
                keys.append(candidate)
    return keys


def fingerprint(key: str) -> str:
    """The sha256 of a public key's text, for the owner to compare."""
    return hashlib.sha256(key.encode("ascii")).hexdigest()


def newest_look(runs_json: str, fetch_log: Callable[[int], str]) -> Look:
    """Return the key of the newest successful ops1 host-age-key look on main.

    Runs are taken newest first. A run whose log has no header line for ops1 and host-age-key is
    not that look and is passed over. The first run that has one is the look: it must hold exactly
    one well-formed key, and if it does not this refuses and never tries an older run.

    Raises:
        RefusalError: when that run holds no single well-formed key, or no run has the header.
    """
    runs = [
        run
        for run in json.loads(runs_json)
        if run.get("event") == EVENT
        and run.get("headBranch") == BRANCH
        and run.get("conclusion") == "success"
    ]
    runs.sort(key=lambda run: str(run["createdAt"]), reverse=True)
    for run in runs:
        keys = keys_after_header(fetch_log(int(run["databaseId"])))
        if keys is None:
            continue
        if len(keys) != 1:
            message = (
                f"the newest {HOST} {CHECK} look ({run['url']}) holds {len(keys)} well-formed "
                "keys, not one; refusing, and not using an older run"
            )
            raise RefusalError(message)
        return Look(str(run["url"]), keys[0], str(run["createdAt"]))
    message = f"no successful {WORKFLOW} dispatch on {BRANCH} looked at {HOST} for {CHECK}"
    raise RefusalError(message)


def gh(args: Sequence[str]) -> str:
    """Run gh and return its standard output."""
    done = subprocess.run(  # noqa: S603
        ["gh", *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout


def runs_argv() -> list[str]:
    """The gh arguments that list the host-look dispatches on main that succeeded."""
    return [
        "run", "list", "-R", REPO,
        "--workflow", WORKFLOW,
        "--branch", BRANCH,
        "--event", EVENT,
        "--status", "success",
        "--limit", RUN_LIMIT,
        "--json", "databaseId,url,createdAt,event,headBranch,conclusion",
    ]  # fmt: skip


def fetch_runs() -> str:
    """The newest successful host-look runs on main, as gh lists them."""
    return gh(runs_argv())


def fetch_log(run_id: int) -> str:
    """The job log of one look run, as gh prints it."""
    return gh(["run", "view", str(run_id), "-R", REPO, "--log"])


def encrypt(plain: bytes, recipient: str) -> bytes:
    """Encrypt the bytes to the recipient: they go in on a pipe, the ciphertext comes back.

    Raises:
        RefusalError: when age is not installed.
    """
    try:
        done = subprocess.run(  # noqa: S603
            ["age", "-r", recipient],  # noqa: S607
            input=plain,
            check=True,
            capture_output=True,
        )
    except FileNotFoundError as error:
        message = "age is not installed on this machine"
        raise RefusalError(message) from error
    return done.stdout


def envelope(access: str, value: bytes) -> bytes:
    """The bytes that are sealed: a line stating the access word, then the value."""
    return f"{ENVELOPE_PREFIX}{access}\n".encode("ascii") + value


def read_value(stdin: Source) -> bytes:
    """Read the value to the end of input with echo off, restoring echo whatever happens."""
    saved = None
    fd = -1
    if stdin.isatty():
        fd = stdin.fileno()
        saved = termios.tcgetattr(fd)
        quiet = list(saved)
        quiet[3] = int(quiet[3]) & ~termios.ECHO
        termios.tcsetattr(fd, termios.TCSADRAIN, quiet)
    try:
        return stdin.read()
    finally:
        if saved is not None:
            termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def write_new(out: Path, data: bytes) -> None:
    """Write a file that must not exist yet."""
    with out.open("xb") as handle:
        handle.write(data)


def write_replacing(out: Path, data: bytes) -> None:
    """Replace a file in one step: a temporary sibling is written, then moved over it."""
    temp = out.with_name(f".{out.name}.new")
    try:
        write_new(temp, data)
        temp.replace(out)
    finally:
        temp.unlink(missing_ok=True)


def run(  # noqa: PLR0913
    name: str,
    access: str,
    read: Callable[[], bytes],
    confirm: Callable[[], bool],
    *,
    replace: bool = False,
    runs_json: Callable[[], str] = fetch_runs,
    log_of: Callable[[int], str] = fetch_log,
    encrypt: Callable[[bytes, str], bytes] = encrypt,
    sealed_dir: Path = SEALED_DIR,
    say: Callable[[str], None] = print,
) -> str:
    """Seal the value and return the message the owner sees.

    Raises:
        RefusalError: before anything is written, with the reason.
    """
    check_name(name)
    owner, group, mode = check_access(access)
    out = sealed_dir / f"{name}.age"
    old: bytes | None = out.read_bytes() if out.exists() else None
    if old is not None and not replace:
        message = (
            f"{out.name} already exists; nothing was written and the old value is kept. To replace "
            "it on purpose add --replace (rotate the credential at its source first: the old "
            "ciphertext stays in git history)"
        )
        raise RefusalError(message)
    if old is None and replace:
        message = f"nothing to replace: {out.name} does not exist; run without --replace"
        raise RefusalError(message)
    look = newest_look(runs_json(), log_of)
    say(
        f"host: {HOST}\ncheck: {CHECK} (workflow {WORKFLOW} on {BRANCH})\n"
        f"run: {look.url}\nrun time: {look.created}\n"
        f"key: {look.key}\nkey sha256: {fingerprint(look.key)}"
    )
    if not confirm():
        message = "not confirmed; the value was not read and nothing was written"
        raise RefusalError(message)
    value = read()
    if not value:
        message = "the value is empty; nothing was written and an old value is kept"
        raise RefusalError(message)
    if not value.strip():
        message = (
            "the value is blank (only spaces or line breaks); nothing was written and an old value "
            "is kept. Paste the value, then press Ctrl-D"
        )
        raise RefusalError(message)
    cipher = encrypt(envelope(access, value), look.key)
    sealed_dir.mkdir(parents=True, exist_ok=True)
    if old is None:
        try:
            write_new(out, cipher)
        except BaseException:
            out.unlink(missing_ok=True)
            raise
        what = f"to {out}"
    else:
        write_replacing(out, cipher)
        what = (
            f"REPLACING {out.name} (previous ciphertext {len(old)} bytes, sha256 "
            f"{hashlib.sha256(old).hexdigest()[:16]}...)"
        )
    return (
        f"sealed {len(value)} bytes for {HOST} as {name} ({owner}:{group} {mode}) {what}\n"
        "commit that file and add its entry to host_age_identity_sealed."
    )


def explain_failure(error: subprocess.CalledProcessError) -> str:
    """A message for a failed tool: its name and status only, never its output or arguments."""
    tool = error.cmd[0] if error.cmd else "a tool"
    return f"REFUSED: {tool} failed with status {error.returncode}; nothing was written"


def main(argv: Sequence[str] | None = None) -> int:
    """Seal one value read from the terminal. Return the exit status."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    parser.add_argument("name")
    parser.add_argument("access", choices=sorted(ACCESS))
    parser.add_argument("--replace", action="store_true", help="replace an existing sealed file")
    args = parser.parse_args(argv)

    def confirm() -> bool:
        sys.stderr.write(f"Type yes to seal {args.name} to this key (anything else stops): ")
        sys.stderr.flush()
        return sys.stdin.buffer.readline().strip() == b"yes"

    def read() -> bytes:
        sys.stderr.write(
            "Type or paste the value, then press Ctrl-D (nothing is echoed; "
            "a line break you type before Ctrl-D is part of the value):\n"
        )
        sys.stderr.flush()
        return read_value(sys.stdin.buffer)

    try:
        message = run(
            args.name,
            args.access,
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
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
