#!/usr/bin/python3
"""Publish one tenant's mail records at Hetzner DNS, for the provisioning controller's publish-mail-dns step.

The controller runs this with `shell: false` and a bare environment (PATH, HOME, LANG). It reads one JSON
object on stdin: {"key", "id", "idempotencyKey", "inputs": {"hostnames": [...]}}. Output is discarded; the
exit status is the outcome.

The API token is never in the environment or argv. It is read from a root-only file given as an argument.

Exit codes (the controller's contract):
  0  done (written now, or already written for this idempotencyKey)
  3  refused, permanent: do not retry (bad request, no zone holds a hostname)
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
API_HOST = "dns.hetzner.com"
API_BASE = "/api/v1"
STDIN_LIMIT = 64 * 1024
RESPONSE_LIMIT = 4 * 1024 * 1024
HTTP_SECONDS = 15.0
TOKEN_LIMIT = 512
EXIT_DONE = 0
EXIT_FAILED = 1
EXIT_REFUSED = 3
KEY = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")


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


def read_token(path: str) -> str:
    """The token from a root-only file. Refuses a file others can read or write. Never echoed."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            body = handle.read(TOKEN_LIMIT + 1)
    except OSError:
        raise Failed("token file is missing or unreadable") from None
    # The program's own user is let through so the tests can run it; it runs as root.
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o077:
        raise Failed("token file is not a private root-only file")
    token = body.decode("utf-8", "replace").strip()
    if not token or len(body) > TOKEN_LIMIT or any(c.isspace() for c in token):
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


def owning_zone(hostname: str, zones: Sequence[Zone]) -> Zone:
    """The longest zone that is the hostname or one of its parents. None: refused."""
    best: Optional[Zone] = None
    for zone in zones:
        if hostname == zone.name or hostname.endswith("." + zone.name):
            if best is None or len(zone.name) > len(best.name):
                best = zone
    if best is None:
        raise Refused("no zone at the provider holds this hostname")
    return best


def relative_name(fqdn: str, zone: Zone) -> str:
    if fqdn == zone.name:
        return "@"
    return fqdn[: -len(zone.name) - 1]


def publish(
    client: DnsClient,
    hostnames: Sequence[str],
    values: records.ProviderValues,
) -> int:
    """Write every record that is not already in place. Returns how many were written."""
    try:
        specs = records.build_records(hostnames, values)
    except records.RecordError as exc:
        raise Refused(str(exc)) from None
    zones = client.zones()
    written = 0
    cache: Dict[str, List[Existing]] = {}
    for spec in specs:
        zone = owning_zone(spec.name, zones)
        if zone.id not in cache:
            cache[zone.id] = client.existing(zone)
        present = {(e.name, e.rtype, e.value) for e in cache[zone.id]}
        rel = relative_name(spec.name, zone)
        if (rel, spec.rtype, spec.value) in present:
            continue
        client.create(zone, rel, spec.rtype, spec.value, spec.ttl)
        cache[zone.id].append(Existing(rel, spec.rtype, spec.value))
        written += 1
    return written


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
    """Thin HTTPS client for the Hetzner DNS API. Tests replace it with a fake."""

    def __init__(self, token: str) -> None:
        self._token = token

    def _request(self, method: str, path: str, body: Optional[Mapping[str, Any]] = None) -> Any:
        conn = http.client.HTTPSConnection(API_HOST, timeout=HTTP_SECONDS)
        try:
            payload = json.dumps(body).encode("utf-8") if body is not None else None
            headers = {"Auth-API-Token": self._token, "Accept": "application/json"}
            if payload is not None:
                headers["Content-Type"] = "application/json"
            conn.request(method, API_BASE + path, body=payload, headers=headers)
            resp = conn.getresponse()
            data = resp.read(RESPONSE_LIMIT + 1)
        finally:
            conn.close()
        if len(data) > RESPONSE_LIMIT:
            raise Failed("provider response too large")
        if resp.status in (400, 422):
            raise Refused("provider refused the record")
        if resp.status >= 300:
            raise Failed(f"provider answered {resp.status}")
        return json.loads(data.decode("utf-8")) if data else {}

    def zones(self) -> List[Zone]:
        out: List[Zone] = []
        page = 1
        while True:
            body = self._request("GET", f"/zones?page={page}&per_page=100")
            out.extend(Zone(str(z["id"]), str(z["name"]).lower()) for z in body.get("zones", []))
            last = body.get("meta", {}).get("pagination", {}).get("last_page", page)
            if page >= int(last):
                return out
            page += 1

    def existing(self, zone: Zone) -> List[Existing]:
        body = self._request("GET", f"/records?zone_id={zone.id}&per_page=100")
        return [Existing(r["name"], r["type"], r["value"]) for r in body.get("records", [])]

    def create(self, zone: Zone, relative: str, rtype: str, value: str, ttl: int) -> None:
        self._request("POST", "/records", {"zone_id": zone.id, "type": rtype, "name": relative, "value": value, "ttl": ttl})


def load_values(path: str) -> records.ProviderValues:
    """The provider's values, from a root-only JSON file the host's role writes (owner supplies the content)."""
    try:
        with open(path, "rb") as handle:
            body = json.loads(handle.read(STDIN_LIMIT).decode("utf-8"))
        return records.ProviderValues(
            spf=str(body["spf"]),
            dkim_selector=str(body["dkimSelector"]),
            dkim_value=str(body["dkimValue"]),
            dmarc=str(body["dmarc"]),
        )
    except (OSError, ValueError, KeyError, TypeError):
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
