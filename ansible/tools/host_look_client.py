"""See host_look_client.comments.md, block 1."""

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
# The public host keys the look trusts beside the secret, by host name (never by address). Each
# line is `NAME ssh-ed25519 KEY`; the delivery checks every line against the host it names.
COMMITTED_HOST_KEYS: Final = Path(__file__).resolve().parent / "look_known_hosts"
# Held equal to `host_look_key_shape` of the host_look role by a test.
KEY_SHAPE: Final = "ssh-ed25519 [A-Za-z0-9+/]{68}"
_KEY_LINE: Final = re.compile(rf"(?P<name>[a-z][a-z0-9]*) (?P<key>{KEY_SHAPE})\Z")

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


def parse_committed(text: str) -> dict[str, str]:
    """Read the committed host keys: host name to `ssh-ed25519 KEY`. Blank and `#` lines skipped.

    Raises:
        Refused: when a line is not `NAME KEY` for a host the look may be asked of, or a host has
            two lines. The text is fixed and repeats nothing from the file.
    """
    keys: dict[str, str] = {}
    for line in text.split("\n"):
        if not line.strip() or line.startswith("#"):
            continue
        match = _KEY_LINE.fullmatch(line)
        if match is None or match["name"] not in look.HOSTS or match["name"] in keys:
            raise Refused("the-committed-host-keys-are-malformed")
        keys[match["name"]] = match["key"]
    return keys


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
    env: Mapping[str, str],
    target: str,
    check: str,
    directory: Path,
    committed: Mapping[str, str] | None = None,
) -> tuple[list[str], list[str]]:
    """Write the key files into `directory` and return (ssh argument list, secrets to mask).

    The only remote word is `check`. The argument list has no shell and holds no caller input.
    `committed` (host name to key) is trusted beside the secret, each key under the address of the
    hop of that name: the target, edge1 as the first jump, edget as the second.

    Raises:
        Refused: when a jump host or its key is not usable.
    """
    known_hosts = directory / "known_hosts"
    known_text = env.get("KNOWN_HOSTS", "").strip() + "\n"
    key = directory / "id"
    key.write_text(env.get("KEY", "").strip() + "\n")
    args = [
        "ssh", "-T", "-i", str(key), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=30",
        "-o", "ServerAliveInterval=30", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
    ]  # fmt: skip
    masks = [target, target.partition("@")[2]]
    host = env.get("HOST", "")
    address = target.partition("@")[2]
    hops = {host: address}
    jump, jump_key = env.get("JUMP_HOST", ""), env.get("JUMP_KEY", "")
    jump2, jump2_key = env.get("JUMP2_HOST", ""), env.get("JUMP2_KEY", "")
    # The cut is by host name. The target's address must be the one its own jump secret names,
    # or the look is refused: a mismatch is never routed through edge1 quietly.
    if host == "edge1":
        if not jump or jump.partition("@")[2] != address:
            raise Refused("the-edge1-address-is-not-its-jump-secret")
        jump = ""
    elif host == "edget":
        if not jump:
            raise Refused("edget-needs-edge1-as-its-first-jump")
        if not jump2 or jump2.partition("@")[2] != address:
            raise Refused("the-edget-address-is-not-its-second-hop-secret")
    if jump:
        if not TARGET.fullmatch(jump) or not jump_key:
            raise Refused("the-jump-host-or-its-key-is-not-usable")
        jump_file = directory / "jump_id"
        jump_file.write_text(jump_key.strip() + "\n")
        config = _stanza("jump_hop", jump, jump_file, known_hosts)
        chain = "jump_hop"
        masks += [jump, jump.partition("@")[2]]
        hops["edge1"] = jump.partition("@")[2]
        # edget's chain is edge1 alone; every other name keeps the second-hop list.
        if host != "edget":
            # The list holds user@address lines; the match is on the address alone.
            second = {
                line.strip().partition("@")[2]
                for line in env.get("JUMP2_HOSTS", "").splitlines()
                if line.strip()
            }
            if jump2 and address in second:
                if not TARGET.fullmatch(jump2) or not jump2_key:
                    raise Refused("the-second-hop-or-its-key-is-not-usable")
                jump2_file = directory / "jump2_id"
                jump2_file.write_text(jump2_key.strip() + "\n")
                config += _stanza("jump_hop2", jump2, jump2_file, known_hosts)
                chain = "jump_hop,jump_hop2"
                masks += [jump2, jump2.partition("@")[2]]
                hops["edget"] = jump2.partition("@")[2]
        (directory / "config").write_text(config)
        args += ["-F", str(directory / "config"), "-o", f"ProxyJump={chain}"]
    trusted = committed or {}
    for name, hop_address in hops.items():
        if name in trusted:
            known_text += f"{hop_address} {trusted[name]}\n"
    known_hosts.write_text(known_text)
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


HOPS: Final = ("jump", "jump2", "target", "unknown")
REASONS: Final = ("auth", "refused", "timeout", "hostkey", "other")
# The lines of an ssh host-key failure that name the address whose key was refused. A missing
# entry prints "No <type> host key is known for <address> and you have requested strict
# checking."; a changed one prints "Host key for <address> has changed ...". The address is
# `[address]:port` off port 22.
HOSTKEY_LINE: Final = re.compile(r"host key is known for |Host key for ")


def _names_address(line: str, address: str) -> bool:
    """True when `line` holds `address` as a whole word, not as part of a longer one."""
    return re.search(rf"(?<![\w.:-]){re.escape(address)}(?![\w.-])", line) is not None


def _hostkey_hop(text: str, hops: Mapping[str, str]) -> str:
    """The hop whose address the host-key lines of `text` name, or "unknown". Never the address."""
    for line in text.splitlines():
        if HOSTKEY_LINE.search(line):
            for hop, address in hops.items():
                if address and _names_address(line, address):
                    return hop
    return "unknown"


def classify_ssh_failure(text: str, hops: Mapping[str, str] | None = None) -> tuple[str, str]:
    """Name the hop and the reason class of an ssh exit 255, from its text, which is never returned.

    With ProxyJump, a plain connect failure is to the jump; a refused forward is the jump's
    refusal; a failed connect from the jump to the target is the target's. A host-key failure
    names the address whose key was refused, so `hops` (hop name to the address that hop uses)
    turns it into the hop; with no match it is unknown. Auth failures are named unknown: a
    jump's own key failure prints the same words.
    """
    if "open failed" in text:
        return ("target", "refused") if "connect failed" in text else ("jump", "refused")
    if "connect to host" in text:
        return ("jump", "timeout") if "timed out" in text else ("jump", "refused")
    if "Host key verification failed" in text:
        return _hostkey_hop(text, hops or {}), "hostkey"
    if "Permission denied" in text:
        return "unknown", "auth"
    if "timed out" in text:
        return "unknown", "timeout"
    return "unknown", "other"


def hop_addresses(env: Mapping[str, str], argv: Sequence[str], target: str) -> dict[str, str]:
    """Map each hop this call's chain used to its address: target, and jump and jump2 if used."""
    chain = next((a.partition("=")[2] for a in argv if a.startswith("ProxyJump=")), "")
    used = chain.split(",") if chain else []
    hops = {"target": target.partition("@")[2]}
    if "jump_hop" in used:
        hops["jump"] = env.get("JUMP_HOST", "").partition("@")[2]
    if "jump_hop2" in used:
        hops["jump2"] = env.get("JUMP2_HOST", "").partition("@")[2]
    return hops


def look_at(
    env: Mapping[str, str], runner: Run | None = None, committed_text: str | None = None
) -> tuple[int, str]:
    """Run one look. Return (exit status, text for the job log: the allowed fields only).

    `committed_text` is the committed host keys; None reads the file of the checkout.
    """
    try:
        host, check, target = read_inputs(env)
        committed = parse_committed(
            COMMITTED_HOST_KEYS.read_text() if committed_text is None else committed_text
        )
    except Refused as refusal:
        return 2, f"host-look refused: {refusal}\n"
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch)
        directory.chmod(0o700)
        try:
            argv, masks = build_ssh(env, target, check, directory, committed)
        except Refused as refusal:
            return 2, f"host-look refused: {refusal}\n"
        code, text = (runner or run_ssh)(argv, SSH_SECONDS)
    kept, dropped = look.filter_output(check, text)
    for secret in sorted(masks, key=len, reverse=True):
        kept = kept.replace(secret, "[host]")
    header = f"host-look host={host} check={check} exit={code}\n"
    if code == 255:
        hop, reason = classify_ssh_failure(text, hop_addresses(env, argv, target))
        header += f"look_ssh_fail_hop={hop} look_ssh_fail_reason={reason}\n"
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
