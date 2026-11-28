#!/usr/bin/env python3
"""Find zone records that would hijack a DNS-01 challenge.

See acme_hijack.comments.md, block 1.
"""

from __future__ import annotations

import argparse
import pathlib
import sys
from dataclasses import dataclass

from zonecheck import Zone, load_zone

CHALLENGE = "_acme-challenge"
DEFAULT_ZONE_FILE = pathlib.Path(__file__).resolve().parent / "zone.json"


@dataclass(frozen=True)
class Finding:
    kind: str
    owner: str
    rtype: str
    detail: str

    def __str__(self) -> str:
        return f"{self.kind}: {self.owner} {self.rtype}: {self.detail}"


def _is_challenge_name(owner: str) -> bool:
    return owner.split(".", 1)[0] == CHALLENGE


def _challenge_for_wildcard(owner: str) -> str:
    """The challenge name a wildcard owner answers: * at the apex, *.P for P."""
    if owner == "*":
        return CHALLENGE
    return f"{CHALLENGE}.{owner[2:]}"


def _has_node(name: str, owners: set[str]) -> bool:
    """True when the name, or a name below it, holds a record (RFC 4592 blocks the wildcard)."""
    return any(owner == name or owner.endswith("." + name) for owner in owners)


def find_hijacks(zone: Zone) -> list[Finding]:
    owners = {name.lower() for name, _ in zone.rrsets}
    findings: list[Finding] = []
    for name, rtype in sorted(zone.rrsets):
        owner = name.lower()
        if rtype == "CNAME" and _is_challenge_name(owner):
            findings.append(
                Finding("cname", name, rtype, f"redirects the DNS-01 lookup of {owner}")
            )
        if rtype == "NS" and owner != "@":
            findings.append(
                Finding(
                    "delegation",
                    name,
                    rtype,
                    f"delegates {owner} and all names below it",
                )
            )
        if owner == "*" or owner.startswith("*."):
            challenge = _challenge_for_wildcard(owner)
            if not _has_node(challenge, owners):
                findings.append(
                    Finding(
                        "wildcard",
                        name,
                        rtype,
                        f"answers {challenge} where the zone has no record",
                    )
                )
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--zone-file", type=pathlib.Path, default=DEFAULT_ZONE_FILE)
    args = parser.parse_args(argv)
    zone = load_zone(args.zone_file)
    findings = find_hijacks(zone)
    for finding in findings:
        print(f"HIJACK {finding}")
    if findings:
        print(
            f"{len(findings)} record(s) would hijack a DNS-01 challenge in {args.zone_file.name}"
        )
        return 1
    print(f"no DNS-01 hijack: {len(zone.rrsets)} rrsets in {args.zone_file.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
