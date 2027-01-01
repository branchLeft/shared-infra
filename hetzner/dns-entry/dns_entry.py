#!/usr/bin/python3
"""Publish one tenant's mail records at Hetzner DNS, for the provisioning controller's publish-mail-dns step.

The controller runs this with `shell: false` and a bare environment (PATH, HOME, LANG). It reads one JSON
object on stdin: {"key", "id", "idempotencyKey", "inputs": {"hostnames": [...]}}. Output is discarded; the
exit status is the outcome.

The API is the Hetzner Cloud API, which holds the zones (hetzner/dnsZone.ts uses hcloud.Zone): zones and
RRSets at api.hetzner.cloud/v1, Bearer token. The token is never in the environment or argv. It is read from
a root-only file given as an argument; so is the values file.

Exit codes (the controller's contract):
  0  done (written now, or already written for this idempotencyKey)
  3  refused, permanent: do not retry (bad request, no zone holds a hostname, a zone Pulumi owns, a
     record that would stop an address wildcard answering, a different SPF or DMARC record already at the name)
  1  failed on the host or at the provider: retried

Idempotency: a marker file per idempotencyKey is written only after every record is in place. A record that
already exists with the same value is not written again.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import stat
import sys
import syslog
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import records  # noqa: E402

DEFAULT_STATE_DIR = "/var/lib/branchleft/dns-entry"
API_HOST = "api.hetzner.cloud"
API_BASE = "/v1"
STDIN_LIMIT = 64 * 1024
RESPONSE_LIMIT = 4 * 1024 * 1024
HTTP_SECONDS = 15.0
TOKEN_LIMIT = 512
EXIT_DONE = 0
EXIT_FAILED = 1
EXIT_REFUSED = 3
# The controller's step id for this program (plan.ts). Any other id is refused: see parse_request.
PUBLISH_STEP_ID = "publish-mail-dns"
# `<tenant>/<step>@<input digest>`, with `#<suffix>` on a repeat (executePlan.ts).
KEY = re.compile(r"\A[A-Za-z0-9._:/@#-]{1,512}\Z")
# Zones Pulumi owns (hetzner/dnsZone.ts), pinned by test to the zone of every hetzner/dns/*.json.
PULUMI_OWNED_ZONES = frozenset({"branchleft.co.uk", "publicpress.co.uk", "trypublicpress.co.uk"})
# The controller's SITES_DOMAIN (services/provisioning-controller/src/sitesDomain.ts). A name one label under it
# shares that zone's mail key and has no records of its own (plan.ts `sharedMailKey`). Writing TXT there would
# also stop the *.sites wildcard answering the name, taking the site offline.
SITES_DOMAIN = "sites.publicpress.co.uk"
ADDRESS_TYPES = frozenset({"A", "AAAA", "CNAME"})
# A name may hold one SPF and one DMARC record; a different one is refused, never added beside.
SINGLE_TXT_TAGS = {"v=spf1": "SPF", "v=DMARC1": "DMARC"}


class Refused(Exception):
    """The request cannot succeed as sent. Exit 3; do not retry."""


class Failed(Exception):
    """The host or provider failed this time. Exit 1; retried."""


@dataclass(frozen=True)
class Zone:
    id: str
    name: str


@dataclass(frozen=True)
class Existing:
    name: str
    rtype: str
    value: str


class DnsClient(Protocol):
    def zones(self) -> List[Zone]: ...
    def existing(self, zone: Zone) -> List[Existing]: ...
    def create(self, zone: Zone, relative: str, rtype: str, value: str, ttl: int) -> None: ...


def read_private(path: str, limit: int) -> bytes:
    """The bytes of a root-only regular file. Refuses a link, a file others can read or write, or a file not
    owned by root. Never echoed."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            body = handle.read(limit + 1)
    except OSError:
        raise Failed("file is missing or unreadable") from None
    # The program's own user is let through so the tests can run it; it runs as root.
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o077:
        raise Failed("file is not a private root-only file")
    if len(body) > limit:
        raise Failed("file is too large")
    return body


def read_token(path: str) -> str:
    """The token from a root-only file. Refuses a file others can read or write. Never echoed."""
    body = read_private(path, TOKEN_LIMIT)
    token = body.decode("utf-8", "replace").strip()
    if not token or any(c.isspace() for c in token):
        raise Failed("token file holds no usable token")
    return token


def parse_request(raw: bytes) -> Tuple[str, List[str]]:
    """The idempotency key and hostnames from the controller's stdin. Refuses anything else."""
    if len(raw) > STDIN_LIMIT:
        raise Refused("request too large")
    try:
        body: Any = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise Refused("request is not JSON") from None
    if not isinstance(body, dict):
        raise Refused("request is not an object")
    # The controller sends publish-mail-dns and withdraw-mail-dns to this entry point with the same inputs.
    # Only publish is implemented: a withdraw must never write records (it would publish a departing tenant's
    # mail records). Removal is not built, so every other id is refused before any provider call.
    if body.get("id") != PUBLISH_STEP_ID:
        raise Refused("request id is not publish-mail-dns; only publish is implemented, withdraw is refused")
    key = body.get("idempotencyKey")
    inputs = body.get("inputs")
    if not isinstance(key, str) or not KEY.match(key):
        raise Refused("idempotencyKey is missing or malformed")
    if not isinstance(inputs, dict) or not isinstance(inputs.get("hostnames"), list):
        raise Refused("inputs.hostnames is missing")
    hosts = inputs["hostnames"]
    if not all(isinstance(h, str) for h in hosts):
        raise Refused("inputs.hostnames holds a non-string")
    return key, hosts


def is_own_site_name(host: str) -> bool:
    """The controller's `isOwnSiteName`: lower case, one label directly under SITES_DOMAIN."""
    suffix = "." + SITES_DOMAIN
    if host != host.lower() or not host.endswith(suffix):
        return False
    label = host[: -len(suffix)]
    return label != "" and "." not in label


def _within(name: str, zone: str) -> bool:
    return name == zone or name.endswith("." + zone)


def owning_zone(hostname: str, zones: Sequence[Zone]) -> Zone:
    """The longest zone at the provider that holds the hostname. Never one of ours that Pulumi owns."""
    if any(_within(hostname, owned) for owned in PULUMI_OWNED_ZONES):
        raise Refused("the hostname is in a zone Pulumi owns")
    holding = [zone for zone in zones if _within(hostname, zone.name)]
    if not holding:
        raise Refused("no zone at the provider holds this hostname")
    return max(holding, key=lambda zone: len(zone.name))


def check_wildcard_kept(rel: str, records_in_zone: Sequence[Existing]) -> None:
    """Creating a name stops a wildcard answering it and its parents (RFC 4592). Refused if that wildcard
    gives an address."""
    labels = [] if rel == "@" else rel.split(".")
    for start in range(len(labels)):
        node = ".".join(labels[start:])
        if any(_within(e.name, node) for e in records_in_zone):
            return
        wildcard = ".".join(["*"] + labels[start + 1 :])
        if any(e.name == wildcard and e.rtype in ADDRESS_TYPES for e in records_in_zone):
            raise Refused(f"writing would stop the wildcard {wildcard} answering {node}")


def relative_name(fqdn: str, zone: Zone) -> str:
    if fqdn == zone.name:
        return "@"
    return fqdn[: -len(zone.name) - 1]


def _single_tag(value: str) -> Optional[str]:
    """The SPF or DMARC tag a TXT value opens with, if it is one of the single-record kinds."""
    plain = value.strip('"')
    for tag in SINGLE_TXT_TAGS:
        if plain.startswith(tag):
            return tag
    return None


def publish(
    client: DnsClient,
    hostnames: Sequence[str],
    values: records.ProviderValues,
) -> int:
    """Write every record that is not already in place. Returns how many were written.

    `hostnames` is every name of the tenant, as the controller sends it: our own site names are skipped."""
    own_domains = [h for h in hostnames if not is_own_site_name(h)]
    if hostnames and not own_domains:
        return 0
    try:
        specs = records.build_records(own_domains, values)
    except records.RecordError as exc:
        raise Refused(str(exc)) from None
    zones = client.zones()
    cache: Dict[str, List[Existing]] = {}
    todo: List[Tuple[Zone, str, records.RecordSpec]] = []
    # Plan every record first, so a refusal on any one writes nothing.
    for host in sorted({h.lower() for h in own_domains}):
        zone = owning_zone(host, zones)
        if zone.id not in cache:
            cache[zone.id] = client.existing(zone)
        # Judged on the zone as it was read, before anything planned here is added to it.
        check_wildcard_kept(relative_name(host, zone), cache[zone.id])
    for spec in specs:
        zone = owning_zone(spec.name, zones)
        if zone.id not in cache:
            cache[zone.id] = client.existing(zone)
        rel = relative_name(spec.name, zone)
        here = [e for e in cache[zone.id] if e.name == rel and e.rtype == spec.rtype]
        if any(e.value == spec.value for e in here):
            continue
        if spec.rtype == "MX" and any(e.rtype == "MX" and e.value != spec.value for e in here):
            raise Refused(f"a different MX record already exists at {spec.name}")
        tag = _single_tag(spec.value)
        if tag is not None and any(_single_tag(e.value) == tag for e in here):
            raise Refused(f"a different {SINGLE_TXT_TAGS[tag]} record already exists at {spec.name}")
        todo.append((zone, rel, spec))
    for zone, rel, spec in todo:
        client.create(zone, rel, spec.rtype, spec.value, spec.ttl)
    return len(todo)


def marker_path(state_dir: str, key: str) -> str:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return os.path.join(state_dir, "done", digest)


def write_marker(state_dir: str, key: str) -> None:
    directory = os.path.join(state_dir, "done")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory)
    with os.fdopen(fd, "w") as handle:
        handle.write(key + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, marker_path(state_dir, key))


def run(raw: bytes, token_file: str, state_dir: str, client_factory: Any, values: records.ProviderValues) -> int:
    try:
        key, hosts = parse_request(raw)
        if os.path.exists(marker_path(state_dir, key)):
            return EXIT_DONE
        token = read_token(token_file)
        client = client_factory(token)
        publish(client, hosts, values)
        write_marker(state_dir, key)
        return EXIT_DONE
    except Refused as exc:
        syslog.syslog(syslog.LOG_ERR, f"dns-entry refused: {exc}")
        return EXIT_REFUSED
    except (Failed, OSError, http.client.HTTPException) as exc:
        syslog.syslog(syslog.LOG_ERR, f"dns-entry failed: {type(exc).__name__}")
        return EXIT_FAILED


class HetznerClient:
    """Thin HTTPS client for the Hetzner Cloud API (zones and RRSets). Tests replace it with a fake."""

    def __init__(self, token: str) -> None:
        self._token = token

    def _request(self, method: str, path: str, body: Optional[Mapping[str, Any]] = None,
                 conflict_ok: bool = False) -> Tuple[int, Any]:
        conn = http.client.HTTPSConnection(API_HOST, timeout=HTTP_SECONDS)
        try:
            payload = json.dumps(body).encode("utf-8") if body is not None else None
            headers = {"Authorization": "Bearer " + self._token, "Accept": "application/json"}
            if payload is not None:
                headers["Content-Type"] = "application/json"
            conn.request(method, API_BASE + path, body=payload, headers=headers)
            resp = conn.getresponse()
            data = resp.read(RESPONSE_LIMIT + 1)
        finally:
            conn.close()
        if len(data) > RESPONSE_LIMIT:
            raise Failed("provider response too large")
        if resp.status == 409:
            if conflict_ok:
                return resp.status, {}
            raise Failed("provider answered 409")
        if resp.status in (400, 422):
            raise Refused("provider refused the record")
        if resp.status >= 300:
            raise Failed(f"provider answered {resp.status}")
        return resp.status, (json.loads(data.decode("utf-8")) if data else {})

    def zones(self) -> List[Zone]:
        out: List[Zone] = []
        page = 1
        while True:
            _, body = self._request("GET", f"/zones?page={page}&per_page=100")
            out.extend(Zone(str(z["id"]), str(z["name"]).lower()) for z in body.get("zones", []))
            last = body.get("meta", {}).get("pagination", {}).get("last_page", page)
            if page >= int(last):
                return out
            page += 1

    def existing(self, zone: Zone) -> List[Existing]:
        """Every value at every RRSet of the zone, read page by page (a zone can hold more than 100)."""
        out: List[Existing] = []
        page = 1
        while True:
            _, body = self._request("GET", f"/zones/{zone.id}/rrsets?page={page}&per_page=100")
            for rrset in body.get("rrsets", []):
                for record in rrset.get("records", []):
                    out.append(Existing(str(rrset["name"]), str(rrset["type"]), str(record["value"])))
            last = body.get("meta", {}).get("pagination", {}).get("last_page", page)
            if page >= int(last):
                return out
            page += 1

    def create(self, zone: Zone, relative: str, rtype: str, value: str, ttl: int) -> None:
        """Create the RRSet. If the RRSet already exists (409), add the value to it instead."""
        status, _ = self._request(
            "POST",
            f"/zones/{zone.id}/rrsets",
            {"name": relative, "type": rtype, "ttl": ttl, "records": [{"value": value}]},
            conflict_ok=True,
        )
        if status == 409:
            # No ttl: the API takes the existing RRSet's TTL, and a different one is a 422.
            self._request(
                "POST",
                f"/zones/{zone.id}/rrsets/{relative}/{rtype}/actions/add_records",
                {"records": [{"value": value}]},
            )


def _dkim_values(raw: Any) -> Dict[str, str]:
    """The per-hostname DKIM keys: an object of hostname to value. Anything else is malformed."""
    if not isinstance(raw, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in raw.items()):
        raise ValueError("dkim is not an object of strings")
    return dict(raw)


def load_values(path: str) -> records.ProviderValues:
    """The provider's values, from a root-only JSON file the host's role writes (same check as the token)."""
    try:
        body = json.loads(read_private(path, STDIN_LIMIT).decode("utf-8"))
        return records.ProviderValues(
            spf=str(body["spf"]),
            dkim_selector=str(body["dkimSelector"]),
            dkim_values=_dkim_values(body["dkim"]),
            dmarc=str(body["dmarc"]),
        )
    except (Failed, ValueError, KeyError, TypeError):
        raise Failed("provider values file is missing or malformed") from None


def main(argv: Sequence[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--values-file", required=True)
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    args = parser.parse_args(list(argv))
    raw = sys.stdin.buffer.read(STDIN_LIMIT + 1)
    try:
        values = load_values(args.values_file)
    except Failed:
        return EXIT_FAILED
    return run(raw, args.token_file, args.state_dir, HetznerClient, values)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
