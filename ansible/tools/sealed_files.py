#!/usr/bin/env python3
"""The agent's side of sealing: record a host's recipient, and place the owner's blocks.

It never sees a secret. The owner's program, seal_host_value.py, prints ciphertext only.

    sealed_files.py recipient HOST [--replace]   take the key from the newest look
    sealed_files.py place HOST [--replace]       read the pasted blocks on standard input

`recipient` reads the newest successful host-look dispatch on main whose log has the host's
host-age-key line and exactly one well-formed key. It writes files/sealed/HOST/recipient.pub, which
the owner's program and the role's check read. It refuses a different key already there unless
--replace.

`place` reads the blocks that seal_host_value.py printed. Only carriage returns, spaces at line ends
and blank lines around blocks are tolerated. Every block is checked before anything is written. Then
each is written, byte for byte, to files/sealed/HOST/NAME.age, and the entry for owner_vars is
printed. It does not edit owner_vars.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess  # noqa: S404
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final, NamedTuple

import seal_host_value as seal

REPO: Final = "branchLeft/shared-infra"
CHECK: Final = "host-age-key"
WORKFLOW: Final = "host-look.yml"
BRANCH: Final = "main"
EVENT: Final = "workflow_dispatch"
RUN_LIMIT: Final = "30"
STATUS_FIELD: Final = "host_age_public_status: "
KEY_FIELD: Final = "host_age_public_key: "
# One log line: an optional `job<TAB>step<TAB>` (gh run view), a BOM maybe, a timestamp, the text.
LOG_LINE: Final = re.compile(
    r"(?:[^\t]*\t[^\t]*\t)?\ufeff?\d{4}-\d\d-\d\dT[\d:.]+Z (?P<text>.*)", re.DOTALL
)
# One line of a block's body: base64 of at most 64 characters (age's armor lines are 64).
BODY_LINE: Final = re.compile(r"[A-Za-z0-9+/=]{1,64}")


class Look(NamedTuple):
    """The run a key came from: its link, its time and the key."""

    url: str
    key: str
    created: str


class Block(NamedTuple):
    """One pasted block: its name and access word, and its armored text, ending in a newline."""

    name: str
    access: str
    armored: str


def header_line(host: str) -> str:
    """The whole line that opens one host's host-age-key look in its log."""
    return f"host-look host={host} check={CHECK} exit=0"


def log_texts(log: str) -> list[str]:
    """The text of each log line, without its job, step and timestamp prefix."""
    texts: list[str] = []
    for raw in log.splitlines():
        found = LOG_LINE.fullmatch(raw.rstrip("\r"))
        if found:
            texts.append(found["text"].rstrip())
    return texts


def keys_after_header(log: str, host: str) -> list[str] | None:
    """The well-formed keys printed after the host's host-age-key header, or None without one.

    Raises:
        RefusalError: when the log holds the header more than once.
    """
    texts = log_texts(log)
    line = header_line(host)
    starts = [i for i, text in enumerate(texts) if text == line]
    if not starts:
        return None
    if len(starts) > 1:
        message = f"the log holds the line {line!r} {len(starts)} times"
        raise seal.RefusalError(message)
    keys: list[str] = []
    ok = False
    for text in texts[starts[0] + 1 :]:
        if text.startswith(STATUS_FIELD):
            ok = text.removeprefix(STATUS_FIELD) == "ok"
        elif ok and text.startswith(KEY_FIELD):
            candidate = text.removeprefix(KEY_FIELD)
            if seal.KEY_PATTERN.fullmatch(candidate):
                keys.append(candidate)
    return keys


def newest_look(runs_json: str, fetch_log: Callable[[int], str], host: str) -> Look:
    """Return the key of the newest successful host-age-key look of this host on main.

    Runs are taken newest first. A run whose log has no header line for this host and host-age-key
    is not that look and is passed over. The first run that has one is the look: it must hold
    exactly one well-formed key, and if it does not this refuses and never tries an older run.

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
        keys = keys_after_header(fetch_log(int(run["databaseId"])), host)
        if keys is None:
            continue
        if len(keys) != 1:
            message = (
                f"the newest {host} {CHECK} look ({run['url']}) holds {len(keys)} well-formed "
                "keys, not one; refusing, and not using an older run"
            )
            raise seal.RefusalError(message)
        return Look(str(run["url"]), keys[0], str(run["createdAt"]))
    message = f"no successful {WORKFLOW} dispatch on {BRANCH} looked at {host} for {CHECK}"
    raise seal.RefusalError(message)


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


def read_key_file(path: Path) -> str | None:
    """The key a recipient file holds, or None when it is missing or not exactly one key line."""
    try:
        return seal.read_recipient(path)
    except seal.RefusalError:
        return None


def record_recipient(
    host: str,
    *,
    replace: bool,
    runs_json: Callable[[], str] = fetch_runs,
    log_of: Callable[[int], str] = fetch_log,
    folder: Path | None = None,
) -> str:
    """Write files/sealed/HOST/recipient.pub from the newest look and return the message.

    Raises:
        RefusalError: when the look is not one key, or the file holds a different key and
            --replace is not given. Nothing is written then.
    """
    seal.check_host(host)
    look = newest_look(runs_json(), log_of, host)
    target = (folder if folder is not None else seal.sealed_folder(host)) / seal.RECIPIENT_FILE
    info = (
        f"host: {host}\nrun: {look.url}\nrun time: {look.created}\n"
        f"key: {look.key}\nkey sha256: {seal.fingerprint(look.key)}"
    )
    if target.exists():
        current = read_key_file(target)
        if current == look.key:
            return f"{info}\n{target} already holds this key; nothing changed"
        if not replace:
            message = (
                f"{target} holds a different key or is malformed; nothing was changed. Check the "
                "run above, then add --replace to replace it on purpose"
            )
            raise seal.RefusalError(message)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(look.key + "\n", encoding="ascii")
    return f"{info}\nwrote {target}"


def parse_blocks(host: str, text: str) -> list[Block]:
    """The blocks in a paste for one host. Blank lines and carriage returns are the only tolerance.

    Raises:
        RefusalError: for text outside a block, a header for another host, a bad name or access, a
            missing BEGIN or END, a body line that is not base64 of at most 64 characters,
            a duplicate name, or no block at all.
    """
    lines = [line.rstrip(" ") for line in text.replace("\r", "").split("\n")]
    while lines and lines[-1] == "":
        lines.pop()
    blocks: list[Block] = []
    seen: set[str] = set()
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if line == "":
            continue
        parts = line.split(" ")
        if len(parts) != 4 or parts[0] != seal.BLOCK_WORD:
            message = f"line {index} is outside a block; only SEALED blocks may be pasted"
            raise seal.RefusalError(message)
        _, pasted_host, name, access = parts
        if pasted_host != host:
            message = f"line {index} is a block for {pasted_host}, not {host}"
            raise seal.RefusalError(message)
        seal.check_name(name)
        seal.check_access(host, access)
        if name in seen:
            message = f"the name {name!r} is in the paste twice"
            raise seal.RefusalError(message)
        seen.add(name)
        if index >= len(lines) or lines[index] != seal.ARMOR_BEGIN:
            message = f"block {name} has no BEGIN line"
            raise seal.RefusalError(message)
        body = [seal.ARMOR_BEGIN]
        index += 1
        while True:
            if index >= len(lines):
                message = f"block {name} has no END line"
                raise seal.RefusalError(message)
            line = lines[index]
            index += 1
            if line == seal.ARMOR_END:
                body.append(seal.ARMOR_END)
                break
            if BODY_LINE.fullmatch(line) is None:
                message = f"block {name}: line {index} is not base64 of at most 64 characters"
                raise seal.RefusalError(message)
            body.append(line)
        blocks.append(Block(name, access, "\n".join(body) + "\n"))
    if not blocks:
        message = "no SEALED block was pasted"
        raise seal.RefusalError(message)
    return blocks


def entry_lines(host: str, blocks: Sequence[Block]) -> list[str]:
    """The YAML entries for host_age_identity_sealed, one per block. Printed, never written."""
    lines = [f"# add these under host_age_identity_sealed in ansible/owner_vars/{host}.yml:"]
    for block in blocks:
        owner, group, mode = seal.check_access(host, block.access)
        lines += [
            f"  - name: {block.name}",
            f"    src: sealed/{host}/{block.name}.age",
            f"    dest: /etc/branchleft/sealed/{block.name}",
            f"    owner: {owner}",
            f"    group: {group}",
            f"    mode: '{mode}'",
        ]
    return lines


def place_blocks(
    host: str,
    text: str,
    *,
    replace: bool,
    folder: Path | None = None,
) -> str:
    """Check every pasted block, then write each one, and return the YAML entries to add.

    Raises:
        RefusalError: before anything is written, when any block is bad or a file exists without
            --replace.
    """
    seal.check_host(host)
    blocks = parse_blocks(host, text)
    target_folder = folder if folder is not None else seal.sealed_folder(host)
    for block in blocks:
        if (target_folder / f"{block.name}.age").exists() and not replace:
            message = (
                f"{block.name}.age already exists; nothing was written. Add --replace to replace "
                "it on purpose"
            )
            raise seal.RefusalError(message)
    target_folder.mkdir(parents=True, exist_ok=True)
    for block in blocks:
        (target_folder / f"{block.name}.age").write_bytes(block.armored.encode("ascii"))
    return "\n".join(
        [f"placed {len(blocks)} file(s) under {target_folder}", *entry_lines(host, blocks)]
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Run one subcommand. Return the exit status."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    recipient = commands.add_parser("recipient", help="write recipient.pub from the newest look")
    recipient.add_argument("host", choices=seal.HOSTS)
    recipient.add_argument("--replace", action="store_true")
    place = commands.add_parser("place", help="place the blocks pasted on standard input")
    place.add_argument("host", choices=seal.HOSTS)
    place.add_argument("--replace", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "recipient":
            message = record_recipient(args.host, replace=args.replace)
        else:
            message = place_blocks(args.host, sys.stdin.read(), replace=args.replace)
    except seal.RefusalError as refusal:
        print(f"REFUSED: {refusal}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as error:
        print(seal.explain_failure(error), file=sys.stderr)
        return 3
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
