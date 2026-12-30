#!/usr/bin/python3
"""The host addresses and host keys the pipeline's secrets hold, all made from one set of facts.

A rebuild reports a new address and host key for each host. This module turns those facts into
the values the environments hold: the plan and apply host list, the known hosts, the push and jump
lists, and the look's target map. It makes no connection, holds no key and writes nothing. The
step that writes the environments is separate and waits for the GitHub App grant (its own note in
the pull request). A set is refused unless every host of `host_look.HOSTS` is given once, so a
partial set never reaches an environment.

Run with `python3 -I`, which leaves this folder off the path except as the script adds it:

    python3 -I host_secret_values.py --facts FACTS.json --login USER --out VALUES.json

FACTS.json is a list of {"name", "address", "host_key"}; host_key is one `ssh-ed25519 KEY` line.
The output is a JSON object keyed by the repository secret names the apply reads. Addresses and
host keys are public; no private key is read or written here.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import json
import re
import struct
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NoReturn

# Run with `python -I`, which leaves the script's own folder off the path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_look  # noqa: E402

# An ed25519 public blob is 51 bytes: the length and name of the type, then the length and the key.
KEY_LINE: Final = re.compile(r"ssh-ed25519 ([A-Za-z0-9+/]{68})\Z")
ED25519_BLOB_LENGTH: Final = 51
HOSTNAME: Final = re.compile(
    r"(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)
# The same shape host_look_client accepts for a target's user, so the look can read what is made.
LOGIN: Final = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
FACT_FIELDS: Final = frozenset({"name", "address", "host_key"})


class HostSecretError(ValueError):
    """A value that must not reach an environment. The message names the cause, never a key."""


def refuse(message: str) -> NoReturn:
    """Stop with `message`; every refusal goes through here.

    Raises:
        HostSecretError: always.
    """
    raise HostSecretError(message)


@dataclass(frozen=True)
class HostFact:
    """What the rebuild reports for one host: look name, address reached at, and key."""

    name: str
    address: str
    host_key: str


def check_address(name: str, address: str) -> None:
    try:
        if str(ipaddress.IPv4Address(address)) == address:
            return
    except ValueError:
        pass
    # A dotted run of digits is an IPv4 address or nothing: "10.0.0.300" is not a hostname.
    all_numeric = re.fullmatch(r"[0-9.]+", address) is not None
    if all_numeric or HOSTNAME.match(address) is None:
        refuse(f"{name}: the address is neither a plain IPv4 address nor a hostname")


def check_host_key(name: str, host_key: str) -> None:
    found = KEY_LINE.match(host_key)
    if found is None:
        refuse(f"{name}: the host key is not one ssh-ed25519 public line")
    try:
        blob = base64.b64decode(found[1], validate=True)
    except binascii.Error:
        refuse(f"{name}: the host key is not base64")
    well_formed = (
        len(blob) == ED25519_BLOB_LENGTH
        and blob[:4] == struct.pack(">I", 11)
        and blob[4:15] == b"ssh-ed25519"
        and blob[15:19] == struct.pack(">I", 32)
    )
    if not well_formed:
        refuse(f"{name}: the host key is not an ed25519 public key")


def check_fact(fact: HostFact) -> None:
    if fact.name not in host_look.HOSTS or fact.name in host_look.NEVER_HOSTS:
        refuse(f"{fact.name}: not a host the look and the delivery may name")
    check_address(fact.name, fact.address)
    check_host_key(fact.name, fact.host_key)


def checked_facts(
    facts: Iterable[HostFact], required: Sequence[str] = host_look.HOSTS
) -> tuple[HostFact, ...]:
    """Every fact checked, each host once, exactly the `required` hosts present; sorted by name.

    A host outside `required` is refused too, so the set given is exactly the set required.
    """
    ordered = list(facts)
    names = [fact.name for fact in ordered]
    if len(set(names)) != len(names):
        refuse("a host is given more than once")
    for fact in ordered:
        check_fact(fact)
    addresses = [fact.address for fact in ordered]
    if len(set(addresses)) != len(addresses):
        refuse("two hosts share an address")
    extra = sorted(set(names) - set(required))
    if extra:
        refuse(f"not a host of the required set: {', '.join(extra)}; nothing is made")
    missing = sorted(set(required) - set(names))
    if missing:
        refuse(f"no fact for: {', '.join(missing)}; nothing is made")
    return tuple(sorted(ordered, key=lambda fact: fact.name))


def load_facts(text: str) -> list[HostFact]:
    """Read the facts file. A refusal names the field, never a value."""
    try:
        data = json.loads(text)
    except ValueError:
        refuse("the facts are not JSON")
    if not isinstance(data, list):
        refuse("the facts are not a list")
    facts: list[HostFact] = []
    for item in data:
        if not isinstance(item, dict) or set(item) != FACT_FIELDS:
            refuse("a fact is not an object with exactly name, address and host_key")
        values = [item["name"], item["address"], item["host_key"]]
        if not all(isinstance(value, str) for value in values):
            refuse("a fact has a field that is not a string")
        facts.append(HostFact(str(values[0]), str(values[1]), str(values[2])))
    return facts


def check_login(login: str) -> None:
    if LOGIN.match(login) is None:
        refuse("the login is not a plain account name")


def _login_at(login: str, fact: HostFact) -> str:
    return f"{login}@{fact.address}"


def ssh_hosts(facts: Sequence[HostFact], login: str) -> str:
    """ANSIBLE_HOSTS: one user@address per line, every host."""
    return "".join(f"{_login_at(login, fact)}\n" for fact in facts)


def known_hosts(facts: Sequence[HostFact]) -> str:
    """ANSIBLE_KNOWN_HOSTS: `address ssh-ed25519 KEY` per host, the form the look also writes."""
    return "".join(f"{fact.address} {fact.host_key}\n" for fact in facts)


def push_hosts(facts: Sequence[HostFact], login: str, names: Iterable[str]) -> str:
    """ANSIBLE_PUSH_HOSTS: the chosen hosts, one user@address per line; empty if none."""
    chosen = set(names)
    known = {fact.name for fact in facts}
    unknown = sorted(chosen - known)
    if unknown:
        refuse(f"push names no host of the list: {', '.join(unknown)}")
    return "".join(f"{_login_at(login, fact)}\n" for fact in facts if fact.name in chosen)


def jump_host(facts: Sequence[HostFact], login: str, name: str | None) -> str:
    """SSH_JUMP_HOST: user@address of the named host, or empty when no jump host is used."""
    if name is None:
        return ""
    found = [fact for fact in facts if fact.name == name]
    if not found:
        refuse(f"jump names no host of the list: {name}")
    return _login_at(login, found[0])


def look_targets(facts: Sequence[HostFact], login: str) -> str:
    """HOST_LOOK_TARGETS: a JSON object of host name to user@address, the shape the look reads."""
    return json.dumps(
        {fact.name: _login_at(login, fact) for fact in facts}, sort_keys=True, separators=(",", ":")
    )


def committed_keys(committed: str) -> dict[str, str]:
    """The committed look_known_hosts as host name to `ssh-ed25519 KEY`."""
    have: dict[str, str] = {}
    for raw in committed.split("\n"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, _, key = line.partition(" ")
        have[name] = key
    return have


def facts_from_known_hosts(saved: str, committed: str, names: Sequence[str]) -> list[HostFact]:
    """One fact per name, its address taken from a saved known-hosts text by the committed key.

    A saved line is `address ssh-ed25519 KEY`. The key is always the committed one; the file only
    says which address showed it. A name with no such address, or with several, is refused, and the
    refusal names hosts only.
    """
    keys = committed_keys(committed)
    seen: dict[str, set[str]] = {}
    for raw in saved.splitlines():
        parts = raw.split()
        if len(parts) >= 3 and not parts[0].startswith(("#", "@", "|")):
            seen.setdefault(f"{parts[1]} {parts[2]}", set()).add(parts[0])
    found = {name: seen.get(keys.get(name, ""), set()) for name in names}
    missing = sorted(name for name, addresses in found.items() if not addresses)
    if missing:
        refuse(f"no address shows the committed key of: {', '.join(missing)}")
    several = sorted(name for name, addresses in found.items() if len(addresses) > 1)
    if several:
        refuse(f"more than one address shows the committed key of: {', '.join(several)}")
    return [HostFact(name, min(found[name]), keys[name]) for name in names]


def first_key_fact(
    saved: str, committed: str, name: str, address: str, others: Sequence[HostFact]
) -> HostFact:
    """The fact for a host with no committed key yet: its key is the saved line at `address`.

    Only ssh-ed25519 lines at that exact address count. The address must show one key, that key
    must be well formed, and it must not be the committed key of any other host, nor may the
    address be one that another host in `others` is reached at. Every refusal names the host only.
    """
    check_address(name, address)
    committed_now = committed_keys(committed)
    if name in committed_now:
        refuse(f"{name}: already has a committed key; it is not enrolled this way")
    shown: set[str] = set()
    for raw in saved.splitlines():
        parts = raw.split()
        if len(parts) >= 3 and parts[0] == address and parts[1] == "ssh-ed25519":
            shown.add(f"{parts[1]} {parts[2]}")
    if not shown:
        refuse(f"{name}: no ssh-ed25519 line of the saved file is at the given address")
    if len(shown) > 1:
        refuse(f"{name}: the given address shows more than one ssh-ed25519 key")
    (key,) = shown
    check_host_key(name, key)
    if address in {fact.address for fact in others}:
        refuse(f"{name}: the given address belongs to another host")
    if key in committed_now.values():
        refuse(f"{name}: the key at the given address is another host's committed key")
    return HostFact(name, address, key)


def look_trust_drift(facts: Sequence[HostFact], committed: str) -> list[str]:
    """The host names whose line in the committed look_known_hosts is not the fact's key, sorted."""
    have = committed_keys(committed)
    return sorted(fact.name for fact in facts if have.get(fact.name) != fact.host_key)


def build_values(
    facts: Iterable[HostFact],
    login: str,
    push_names: Iterable[str] = (),
    jump_name: str | None = None,
) -> dict[str, str]:
    """Every value the environments need, keyed by repository secret name.

    ANSIBLE_PUSH_HOSTS is left out when no host is pushed: the apply reads an absent secret as
    "every host on the pull route", and the copy step refuses an empty one.
    """
    check_login(login)
    checked = checked_facts(facts)
    values = {
        "ANSIBLE_HOSTS": ssh_hosts(checked, login),
        "ANSIBLE_KNOWN_HOSTS": known_hosts(checked),
        "SSH_JUMP_HOST": jump_host(checked, login, jump_name),
        "HOST_LOOK_TARGETS": look_targets(checked, login),
    }
    pushed = push_hosts(checked, login, push_names)
    if pushed:
        values["ANSIBLE_PUSH_HOSTS"] = pushed
    return {name: value for name, value in values.items() if value}


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(description="Make the host secret values from host facts.")
    parser.add_argument("--facts", type=Path, required=True)
    parser.add_argument("--login", required=True)
    parser.add_argument("--push", action="append", default=[])
    parser.add_argument("--jump", default=None)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        values = build_values(load_facts(args.facts.read_text()), args.login, args.push, args.jump)
    except HostSecretError as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    args.out.write_text(json.dumps(values, sort_keys=True) + "\n")
    print(f"made {len(values)} values; none printed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
