#!/usr/bin/env python3
"""A stand-in for iptables and iptables-restore for the activitypub_firewall scenario.

The scenario's container has no netfilter. This models only what the role's apply script uses:
-S CHAIN, -I CHAIN POS RULE, -D CHAIN RULE, and iptables-restore --noflush on a file with :CHAIN
declarations, -F and -A lines. State is one JSON file, so every call sees the last one's changes.
It answers as the binary it is invoked as, by argv[0].
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

STATE = Path(os.environ.get("FAKE_IPTABLES_STATE", "/var/lib/fake-iptables/state.json"))


def load() -> dict[str, list[str]]:
    return json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}


def save(chains: dict[str, list[str]]) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(chains, indent=1), encoding="utf-8")


def fail(message: str) -> int:
    sys.stderr.write(message + "\n")
    return 1


def restore(path: str) -> int:
    chains = load()
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("*") or line == "COMMIT":
            continue
        if line.startswith(":"):
            name = line[1:].split()[0]
            chains.setdefault(name, [])
        elif line.startswith("-F "):
            chains[line.split()[1]] = []
        elif line.startswith("-A "):
            chain = line.split()[1]
            if chain not in chains:
                return fail(f"iptables-restore: no chain {chain}")
            chains[chain].append(line)
        else:
            return fail(f"iptables-restore: unexpected line {line!r}")
    save(chains)
    return 0


def main() -> int:
    name = Path(sys.argv[0]).name
    args = sys.argv[1:]
    if name == "iptables-restore":
        if args[:1] == ["--noflush"]:
            args = args[1:]
        return restore(args[0])
    chains = load()
    if args[:1] == ["-S"]:
        chain = args[1]
        if chain not in chains:
            return fail("iptables: No chain/target/match by that name.")
        print(f"-N {chain}")
        for rule in chains[chain]:
            print(rule)
        return 0
    if args[:1] == ["-I"]:
        chain, position, spec = args[1], int(args[2]), " ".join(args[3:])
        if chain not in chains:
            return fail("iptables: No chain/target/match by that name.")
        chains[chain].insert(position - 1, f"-A {chain} {spec}")
        save(chains)
        return 0
    if args[:1] == ["-D"]:
        chain, spec = args[1], " ".join(args[2:])
        rule = f"-A {chain} {spec}"
        if rule not in chains.get(chain, []):
            return fail("iptables: Bad rule (does a matching rule exist in that chain?).")
        chains[chain].remove(rule)
        save(chains)
        return 0
    return fail(f"fake iptables: unsupported arguments {args!r}")


if __name__ == "__main__":
    sys.exit(main())
