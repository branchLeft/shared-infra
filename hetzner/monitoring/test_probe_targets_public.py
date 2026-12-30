#!/usr/bin/env python3
"""Every external probe and status-page target must answer in public DNS.

The targets are read from the committed generated outputs (the Prometheus
blackbox_http job, both variants, and the status page config), which
hetzner/monitoring/render.ts and hetzner/status/render.ts render from sites.ts.
Each target's hostname is checked against the zone files the repo manages
(hetzner/dns/*.json, the source of truth the zone is compared with), offline:
no DNS is queried here.

A target fails when its address record is `hetzner_only` (declared for Hetzner
and never served by the registrar) in a zone whose delegation is still at the
registrar, or when no public address record exists for it in any managed zone.
A zone whose file says `"delegated_to": "hetzner"` is served by Hetzner's own
nameservers, so its `hetzner_only` records are public and may be probed. The inventory has no
`held` field: sites.ts states a held service by removing its entry, so a held
hostname that is still a target fails the same way, because it is not in public
DNS. The one non-public name allowed is the status page's own compose target
(hetzner/status/render.ts, TEST_TARGET_SERVICE), named here explicitly.
"""

from __future__ import annotations

import json
import pathlib
import re
import unittest
from dataclasses import dataclass

HETZNER = pathlib.Path(__file__).resolve().parent.parent
DNS = HETZNER / "dns"
ZONE_FILES = (
    DNS / "zone.json",
    DNS / "publicpress.co.uk.json",
    DNS / "trypublicpress.co.uk.json",
    DNS / "robertandadele2026.co.uk.json",
)
PROMETHEUS_FILES = (
    HETZNER / "monitoring" / "stack" / "prometheus" / "prometheus.yml",
    HETZNER / "monitoring" / "stack" / "prometheus" / "prometheus.demo1.yml",
)
STATUS_CONFIG = HETZNER / "status" / "stack" / "config.yaml"

# hetzner/status/render.ts: the compose service the page probes to stay up.
TEST_TARGET_SERVICE = "status-test-target"
ADDRESS_TYPES = ("A", "AAAA", "CNAME")
HETZNER_ONLY = "hetzner_only"

URL = re.compile(r"https?://([^/:\s]+)")
JOB_HEADER = re.compile(r"^  - job_name: (\S+)\s*$")
PROBE_TARGET = re.compile(r"^\s+- (https://\S+)\s*$")
STATUS_URL = re.compile(r"^\s+url: (https?://\S+)\s*$")


@dataclass(frozen=True)
class Zone:
    name: str
    rrsets: frozenset[tuple[str, str]]
    hetzner_only: frozenset[tuple[str, str]]
    delegated_to_hetzner: bool = False


def load_zone(data: dict[str, object]) -> Zone:
    rrsets = frozenset(
        (str(entry["name"]), str(entry["type"]))
        for entry in data["rrsets"]  # type: ignore[attr-defined]
    )
    hidden = frozenset(
        (str(entry["name"]), str(entry["type"]))
        for entry in data.get(HETZNER_ONLY, [])  # type: ignore[attr-defined]
    )
    delegated = data.get("delegated_to") == "hetzner"
    return Zone(str(data["zone"]), rrsets, hidden, delegated)


def load_zones(paths: tuple[pathlib.Path, ...] = ZONE_FILES) -> list[Zone]:
    return [load_zone(json.loads(path.read_text())) for path in paths]


def blackbox_targets(text: str) -> list[str]:
    """The hostnames of every target in the blackbox_http job, in file order."""
    hosts: list[str] = []
    in_job = False
    for line in text.splitlines():
        header = JOB_HEADER.match(line)
        if header:
            in_job = header.group(1) == "blackbox_http"
            continue
        if not in_job:
            continue
        target = PROBE_TARGET.match(line)
        if target:
            hosts.append(URL.match(target.group(1)).group(1))  # type: ignore[union-attr]
    return hosts


def status_targets(text: str) -> list[str]:
    """The hostnames of every endpoint `url:` in the status page config."""
    hosts: list[str] = []
    for line in text.splitlines():
        found = STATUS_URL.match(line)
        if found:
            hosts.append(URL.match(found.group(1)).group(1))  # type: ignore[union-attr]
    return hosts


def public_problem(host: str, zones: list[Zone]) -> str | None:
    """Why `host` cannot answer in public DNS, or None when it can."""
    if "." not in host:
        if host == TEST_TARGET_SERVICE:
            return None
        return f"{host}: a single-label name that is not the status test target"
    matches = [z for z in zones if host == z.name or host.endswith("." + z.name)]
    if not matches:
        return f"{host}: in no zone the repo manages"
    zone = max(matches, key=lambda z: len(z.name))
    label = "@" if host == zone.name else host[: -len(zone.name) - 1]
    marked = [t for t in ADDRESS_TYPES if (label, t) in zone.hetzner_only]
    if marked and not zone.delegated_to_hetzner:
        return f"{host}: {'/'.join(marked)} is hetzner_only in {zone.name} (not served publicly)"
    if not any((label, t) in zone.rrsets for t in ADDRESS_TYPES):
        return f"{host}: no public address record in {zone.name}"
    if marked and not any((label, t) in zone.rrsets for t in marked):
        return f"{host}: {'/'.join(marked)} is hetzner_only but not declared in {zone.name}"
    return None


def problems(hosts: list[str], zones: list[Zone]) -> list[str]:
    return [p for p in (public_problem(h, zones) for h in hosts) if p is not None]


def all_target_hosts() -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for path in PROMETHEUS_FILES:
        found[str(path.relative_to(HETZNER))] = blackbox_targets(path.read_text())
    found[str(STATUS_CONFIG.relative_to(HETZNER))] = status_targets(STATUS_CONFIG.read_text())
    return found


class ProbeTargetsArePublicTests(unittest.TestCase):
    def test_the_parsers_find_the_targets_they_are_meant_to_check(self) -> None:
        # A parser that matches nothing would pass every check below: pin the
        # known public names so an empty or broken read goes red here.
        found = all_target_hosts()
        for path, hosts in found.items():
            self.assertIn("portal.publicpress.co.uk", hosts, path)
            self.assertIn("status.branchleft.co.uk", hosts, path)

    def test_no_generated_target_is_hetzner_only_or_missing_from_public_dns(self) -> None:
        zones = load_zones()
        failures = {
            path: problems(hosts, zones) for path, hosts in all_target_hosts().items()
        }
        failures = {path: found for path, found in failures.items() if found}
        self.assertEqual(
            failures,
            {},
            "a probe or status-page target must answer in public DNS "
            "(see hetzner/monitoring/test_probe_targets_public.py)",
        )

    def test_a_hetzner_only_address_record_is_refused(self) -> None:
        zone = load_zone(
            {
                "zone": "example.test",
                "rrsets": [{"name": "start", "type": "A"}],
                HETZNER_ONLY: [{"name": "start", "type": "A"}],
            }
        )
        self.assertIn("hetzner_only", public_problem("start.example.test", [zone]) or "")

    def test_a_hetzner_only_record_is_public_once_the_zone_is_delegated(self) -> None:
        data = {
            "zone": "example.test",
            "rrsets": [{"name": "start", "type": "A"}],
            HETZNER_ONLY: [{"name": "start", "type": "A"}],
            "delegated_to": "hetzner",
        }
        self.assertIsNone(public_problem("start.example.test", [load_zone(data)]))

    def test_a_delegated_zone_still_refuses_a_name_with_no_record(self) -> None:
        data = {
            "zone": "example.test",
            "rrsets": [{"name": "www", "type": "A"}],
            HETZNER_ONLY: [{"name": "start", "type": "A"}],
            "delegated_to": "hetzner",
        }
        self.assertIn("no public address record", public_problem("start.example.test", [load_zone(data)]) or "")

    def test_a_name_with_no_public_record_is_refused(self) -> None:
        zone = load_zone({"zone": "example.test", "rrsets": [{"name": "www", "type": "A"}]})
        self.assertIn("no public address record", public_problem("gone.example.test", [zone]) or "")

    def test_a_name_in_no_managed_zone_is_refused(self) -> None:
        zone = load_zone({"zone": "example.test", "rrsets": [{"name": "www", "type": "A"}]})
        self.assertIn("no zone the repo manages", public_problem("www.other.test", [zone]) or "")

    def test_a_published_name_passes(self) -> None:
        zone = load_zone({"zone": "example.test", "rrsets": [{"name": "www", "type": "A"}]})
        self.assertIsNone(public_problem("www.example.test", [zone]))

    def test_the_status_test_target_is_the_only_single_label_name_allowed(self) -> None:
        self.assertIsNone(public_problem(TEST_TARGET_SERVICE, []))
        self.assertIn("single-label", public_problem("ops1", []) or "")


if __name__ == "__main__":
    unittest.main()
