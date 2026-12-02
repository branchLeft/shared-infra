"""The workflow's end of the look: ask one host for one check and print only its allowed fields.

`host-look.yml` runs this with the two choices and the secrets in the environment and nothing on
the command line. The host is looked up by name in a closed list, the target address comes from a
secret map, and the one word sent over the connection is the check name, which the look program on
the host looks up again in its own closed table. No shell is used, so nothing that is typed can
become part of a command. The look key's forced command on the host is what bounds a stolen key;
this program is the convenience in front of it, held to the same lists.

The job log is world-readable, so nothing the host or ssh printed is passed on as it came: each
line is kept only if it is a field of the check's schema in `host_look.py` with a value of its
type. Any other line (an ssh error with an address, a line a changed host program printed) is
dropped and only counted, so the log holds the fields and nothing else.
"""

from __future__ import annotations

import json
import os
import re
import subprocess  # noqa: S404 (the one ssh call, an argument list)
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Final

import host_look as look

TARGET: Final = re.compile(r"[a-z_][a-z0-9_-]{0,31}@[A-Za-z0-9][A-Za-z0-9.:-]{0,252}\Z")
SSH_SECONDS: Final = 150

Run = Callable[[Sequence[str], int], tuple[int, str]]


class Refused(Exception):  # noqa: N818 (a refusal, named for what it says)
    """The inputs were not accepted. The text is fixed and repeats nothing the caller typed."""


def read_inputs(env: Mapping[str, str]) -> tuple[str, str, str]:
    """Validate host, check and the target. Return the three (host, check, user@address).

    Raises:
        Refused: when the host or check is outside the lists, or the target is missing or malformed.
    """
    host, check = env.get("HOST", ""), env.get("CHECK", "")
    if host not in look.HOSTS:
        raise Refused("host-is-not-on-the-list-of-hosts-that-may-be-looked-at")
    if check not in look.CHECKS:
        raise Refused("check-is-not-on-the-list-of-checks")
    try:
        targets = json.loads(env.get("TARGETS", ""))
    except json.JSONDecodeError as error:
        raise Refused("the-target-map-is-not-json") from error
    target = targets.get(host) if isinstance(targets, dict) else None
    if not isinstance(target, str) or not TARGET.fullmatch(target):
        raise Refused("no-usable-target-for-this-host")
    return host, check, target


def _stanza(alias: str, hop: str, key_file: Path, known_hosts: Path) -> str:
    user, _, address = hop.partition("@")
    return (
        f"Host {alias}\n  HostName {address}\n  User {user}\n  IdentityFile {key_file}\n"
        f"  IdentitiesOnly yes\n  BatchMode yes\n  StrictHostKeyChecking yes\n"
        f"  UserKnownHostsFile {known_hosts}\n  GlobalKnownHostsFile /dev/null\n"
        "  ConnectTimeout 30\n  ServerAliveInterval 30\n  ForwardAgent no\n"
        "  ClearAllForwardings yes\n"
    )


def build_ssh(
    env: Mapping[str, str], target: str, check: str, directory: Path
) -> tuple[list[str], list[str]]:
    """Write the key files into `directory` and return (ssh argument list, secrets to mask).

    The only remote word is `check`. The argument list has no shell and holds no caller input.

    Raises:
        Refused: when a jump host or its key is not usable.
    """
    known_hosts = directory / "known_hosts"
    known_hosts.write_text(env.get("KNOWN_HOSTS", "").strip() + "\n")
    key = directory / "id"
    key.write_text(env.get("KEY", "").strip() + "\n")
    args = [
        "ssh", "-T", "-i", str(key), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=30",
        "-o", "ServerAliveInterval=30", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
    ]  # fmt: skip
    masks = [target, target.partition("@")[2]]
    jump, jump_key = env.get("JUMP_HOST", ""), env.get("JUMP_KEY", "")
    if jump:
        if not TARGET.fullmatch(jump) or not jump_key:
            raise Refused("the-jump-host-or-its-key-is-not-usable")
        jump_file = directory / "jump_id"
        jump_file.write_text(jump_key.strip() + "\n")
        config = _stanza("jump_hop", jump, jump_file, known_hosts)
        chain = "jump_hop"
        masks += [jump, jump.partition("@")[2]]
        jump2, jump2_key = env.get("JUMP2_HOST", ""), env.get("JUMP2_KEY", "")
        # The list holds user@address lines; the match is on the address alone.
        second = {
            line.strip().partition("@")[2]
            for line in env.get("JUMP2_HOSTS", "").splitlines()
            if line.strip()
        }
        if jump2 and target.partition("@")[2] in second:
            if not TARGET.fullmatch(jump2) or not jump2_key:
                raise Refused("the-second-hop-or-its-key-is-not-usable")
            jump2_file = directory / "jump2_id"
            jump2_file.write_text(jump2_key.strip() + "\n")
            config += _stanza("jump_hop2", jump2, jump2_file, known_hosts)
            chain = "jump_hop,jump_hop2"
            masks += [jump2, jump2.partition("@")[2]]
        (directory / "config").write_text(config)
        args += ["-F", str(directory / "config"), "-o", f"ProxyJump={chain}"]
    for name in ("id", "jump_id", "jump2_id", "config", "known_hosts"):
        path = directory / name
        if path.exists():
            path.chmod(0o600)
    return [*args, "--", target, check], [m for m in masks if m]


def run_ssh(argv: Sequence[str], timeout: int) -> tuple[int, str]:
    """Start the one ssh call: an argument list, no shell, nothing on standard input."""
    try:
        done = subprocess.run(  # noqa: S603
            list(argv), shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=timeout, check=False,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        return 124, "ssh timed out\n"
    return done.returncode, done.stdout.decode("utf-8", errors="replace")


def look_at(env: Mapping[str, str], runner: Run | None = None) -> tuple[int, str]:
    """Run one look. Return (exit status, text for the job log: the allowed fields only)."""
    try:
        host, check, target = read_inputs(env)
    except Refused as refusal:
        return 2, f"host-look refused: {refusal}\n"
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch)
        directory.chmod(0o700)
        try:
            argv, masks = build_ssh(env, target, check, directory)
        except Refused as refusal:
            return 2, f"host-look refused: {refusal}\n"
        code, text = (runner or run_ssh)(argv, SSH_SECONDS)
    kept, dropped = look.filter_output(check, text)
    for secret in sorted(masks, key=len, reverse=True):
        kept = kept.replace(secret, "[host]")
    header = f"host-look host={host} check={check} exit={code}\n"
    tail = f"lines_dropped: {dropped}\n" if dropped else ""
    return (0 if code == 0 else 1), header + kept + tail


def main() -> int:
    """Read the environment, print the answer, and exit with its status."""
    env = dict(os.environ)
    try:
        host, _, target = read_inputs(env)
    except Refused:
        pass
    else:
        for value in (
            target,
            target.partition("@")[2],
            env.get("JUMP_HOST", ""),
            env.get("JUMP2_HOST", ""),
        ):
            if value:
                sys.stdout.write(f"::add-mask::{value}\n")
        _ = host
    code, text = look_at(env)
    sys.stdout.write(text)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
