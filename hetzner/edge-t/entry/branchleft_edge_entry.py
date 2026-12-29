#!/usr/bin/python3
"""Publish or withdraw one tenant's hostname descriptor on edge-t, and keep the edge's routes in step.

It is the only writer of the descriptor directory the certificate check reads, of the routes
file Caddy reads, and of the media folder file Caddy reads, and it writes them under one lock. A
tenant's entry cannot take another's hostname, backend or media folder. A descriptor that names
media gets one `<folder> <shard>` line; a descriptor that names none leaves the stored line alone.
See hetzner/edge-t/render.md, "Tenant names are data" and "The media address".

Exit codes: 0 done; 1 refused, nothing written (permanent); 2 usage; 3 failed on the host (retry).
"""

from __future__ import annotations

import contextlib
import fcntl
import http.client
import ipaddress
import json
import os
import re
import socket
import stat
import sys
import syslog
import tempfile
from dataclasses import dataclass
from typing import Any, BinaryIO, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

DESCRIPTOR_DIR = "/var/lib/branchleft/edge-descriptors"
ROUTES_DIR = "/etc/branchleft/edge-tenants"
ZONES_FILE = "/etc/branchleft/edge-zones.json"
TARGETS_FILE = "/etc/branchleft/edge-targets.json"
ADMIN_SOCKET = "/var/lib/branchleft/edge-admin/admin.sock"
CADDYFILE = "/opt/branchleft/edge/caddy/Caddyfile"
ROUTES_NAME = "routes.map"
# One line per served tenant: host, live colour, the port routes.map sends the name to, and the live
# colour's own port. The host-look check `edge-live-colour` reads it; it is written with routes.map.
# Not `*.map`: Caddy imports every `*.map` in this directory as a route map (tenants.ts), so a map
# named this way would be read as routes and refuse the whole configuration.
LIVE_COLOURS_NAME = "live-colours.txt"
LOCK_NAME = ".lock"
# The media side (render.md, "The media address"). One `<folder> <shard>` line per tenant whose media is
# served, in one file under FOLDERS_DIR that Caddy imports from a read-only mount of MEDIA_DIR. The
# bucket-to-shard file is rendered from media.ts and is the one list of shards this program reads.
MEDIA_DIR = "/etc/branchleft/edge-media"
FOLDERS_DIR_NAME = "folders"
FOLDER_MAP_NAME = "media.map"
SHARDS_FILE = "/etc/branchleft/edge-media-shards.json"
# What Caddy's folder lookup maps a folder to (media.ts, `{media_shard}`), read back from the running configuration.
MEDIA_PLACEHOLDER = "{media_shard}"

# Read at most one byte past the limit, so an oversize body is detected
# without buffering all of it.
STDIN_LIMIT = 64 * 1024

# \A and \Z rather than ^ and $: `$` also matches before a trailing newline.
SLUG = re.compile(r"\A[a-z0-9-]{1,63}\Z")
# The label rule of render-core's validate.ts (lower case only), so a name differs from its
# siteUrl in nothing but a spelling this program refuses.
LABEL = re.compile(r"\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")
NUMERIC_LAST_LABEL = re.compile(r"\A(0x[0-9a-f]+|[0-9]+)\Z", re.IGNORECASE)
MAX_FQDN = 253
# The ports the app host's claim gives to customer sites: 250 blocks of four from 40000, so 40000 to
# 40999 (the tenant_entry role's PORT_BASE, PORT_BLOCKS and PORT_BLOCK_SIZE, which a test holds this
# equal to). Colour a and colour b of any block are inside it. Any other port on an app host is an
# exporter, a database or a service of the host's own, and no name may be routed to it.
MIN_PORT = 40000
MAX_PORT = 40999
# The two colours of a tenant's slot. The descriptor's `live` names the one the edge routes to.
LIVE_COLOURS = ("a", "b")
# RFC 1918 only: Python's is_private also admits 0.0.0.0, loopback and link-local ranges.
PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
# The only shape a route line may take, checked again as each line is made.
ROUTE_LINE = re.compile(r"\A[a-z0-9.-]+ [0-9.]+:[0-9]+\Z")
# The addresses file is a short list of hosts; more than this is a mistake, not a fleet.
MAX_TARGETS = 256
# A media folder is the gateway's rule (16 to 128 of letters, digits, `_` and `-`), the same pattern as
# media.ts FOLDER_PATTERN; a bucket is media.ts BUCKET_NAME; a shard is media.ts SHARD_NAME.
FOLDER = re.compile(r"\A[A-Za-z0-9_-]{16,128}\Z")
BUCKET = re.compile(r"\A(?!-)[a-z0-9-]{3,63}(?<!-)\Z")
SHARD = re.compile(r"\A[a-z][a-z0-9]{0,15}\Z")
# What the Caddyfile's lookup maps a Host to (hetzner/edge-t/tenants.ts, TENANT_UPSTREAM). The running
# configuration is read by this name to see which routes Caddy is serving.
UPSTREAM_PLACEHOLDER = "{tenant_upstream}"
# The running configuration grows with the tenants, the Caddyfile does not.
ADMIN_RESPONSE_LIMIT = 32 * 1024 * 1024
CADDYFILE_LIMIT = 8 * 1024 * 1024
ADMIN_READ_SECONDS = 10.0
# A load adapts, provisions and swaps the configuration; the old servers stop in the background.
ADMIN_LOAD_SECONDS = 60.0

VERBS = ("publish", "withdraw", "routes")

USAGE = (
    "usage: branchleft-edge-entry publish SLUG   (descriptor JSON on stdin)\n"
    "       branchleft-edge-entry withdraw SLUG\n"
    "       branchleft-edge-entry routes"
)

# The one argument the controller's forced-command key and its sudoers line both carry. The request
# is then read from SSH_ORIGINAL_COMMAND, which sshd sets to what the client sent. Held equal to the
# edge_entry role's constant by that role's tests.
SERVE_FLAG = "--from-ssh"
# What that key may ask for: the verb and the slug, one space apart, and nothing else. `routes` is
# root's (the controller never needs it) and so is every other shape: a second word, a different
# space, a newline, a shell character. \A and \Z, not ^ and $, which let a trailing newline pass.
SSH_REQUEST = re.compile(r"\A(publish|withdraw) ([a-z0-9-]{1,63})\Z")
SSH_USAGE = "usage: publish SLUG   (descriptor JSON on stdin)\n       withdraw SLUG"

ROUTES_HEADER = "# Generated by branchleft-edge-entry from the descriptor directory. Do not edit."
LIVE_COLOURS_HEADER = (
    "# Generated by branchleft-edge-entry from the descriptor directory: host, live colour, routed "
    "port, live colour's port. Do not edit."
)


class EntryError(Exception):
    """A refusal caused by the caller's input. Nothing is written."""


class HostError(Exception):
    """The host is not set up to take the request. Nothing is written."""


class ServeError(HostError):
    """Caddy did not take the routes, or did not show it did. The files are put back as they were."""


@dataclass(frozen=True)
class Zones:
    """What the host's two files supply: the zones, and the tenant addresses of its app hosts.

    An empty `app_hosts` names no address, so every descriptor is refused.
    """

    platform_zone: str
    owned_domains: Tuple[str, ...]
    app_hosts: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Claim:
    """What one descriptor asks the edge for: one name, and the one backend that serves it."""

    slug: str
    hostname: str
    upstream: str
    live: str
    live_port: int
    # (folder, bucket) when the descriptor names media, else None.
    media: Optional[Tuple[str, str]] = None


def is_fqdn(value: Any) -> bool:
    if not isinstance(value, str) or not value or len(value) > MAX_FQDN:
        return False
    labels = value.split(".")
    if len(labels) < 2 or not all(LABEL.match(label) for label in labels):
        return False
    return NUMERIC_LAST_LABEL.match(labels[-1]) is None


def load_targets(path: str) -> Tuple[str, ...]:
    """The tenant addresses of the app hosts, from the one file the host delivers: {"appHostIps": [...]}.

    Only root may be able to write it, because every route this program makes points at one of them.
    A missing or unusable file is the host's fault (exit 3) and stops every verb, so a bad file never
    empties the routes.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            body = handle.read(STDIN_LIMIT + 1)
    except OSError:
        raise HostError("targets file is missing or unreadable") from None
    # The program's own user is let through so the tests can run it; it runs as root.
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
        raise HostError("targets file is not a file that only root can write")
    try:
        raw = json.loads(body.decode("utf-8"))
    except ValueError:
        raw = None
    hosts = raw.get("appHostIps") if isinstance(raw, dict) and set(raw) == {"appHostIps"} else None
    usable = isinstance(hosts, list) and 0 < len(hosts) <= MAX_TARGETS
    found: List[str] = []
    for item in hosts if usable and isinstance(hosts, list) else []:
        try:
            address = ipaddress.IPv4Address(item) if isinstance(item, str) else None
        except ValueError:
            address = None
        if address is None or str(address) != item or not any(address in n for n in PRIVATE_NETWORKS):
            usable = False
            break
        found.append(item)
    if not usable:
        raise HostError("targets file is not usable")
    return tuple(sorted(set(found)))


def load_zones(path: str, targets_path: str) -> Zones:
    try:
        with open(path, "rb") as handle:
            raw = json.loads(handle.read(STDIN_LIMIT).decode("utf-8"))
    except (OSError, ValueError):
        raise HostError("zone configuration is missing or unreadable") from None
    zone = raw.get("platformZone") if isinstance(raw, dict) else None
    owned = raw.get("ownedDomains") if isinstance(raw, dict) else None
    if (
        not is_fqdn(zone)
        or not isinstance(owned, list)
        or not owned
        or not all(is_fqdn(domain) for domain in owned)
    ):
        raise HostError("zone configuration is not usable")
    return Zones(zone, tuple(owned), load_targets(targets_path))


def validate_slug(slug: str) -> str:
    if not SLUG.match(slug):
        raise EntryError(f"invalid slug: {slug!r}")
    return slug


def read_descriptor(stream: BinaryIO, *, limit: int = STDIN_LIMIT) -> Dict[str, Any]:
    body = stream.read(limit + 1)
    if len(body) > limit:
        raise EntryError(f"descriptor on stdin exceeds {limit} bytes")
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise EntryError("descriptor on stdin is not valid JSON") from None
    if not isinstance(parsed, dict):
        raise EntryError("descriptor on stdin must be a JSON object")
    return parsed


def served_hostname(descriptor: Dict[str, Any], zones: Zones) -> str:
    """The one name the descriptor is served on, by the rules of render-core's servedHostnameOf."""
    if descriptor.get("kind") != "tenant":
        raise EntryError("only a paying tenant is published (kind must be tenant)")
    spec = descriptor.get("hostname")
    if not isinstance(spec, dict):
        raise EntryError("hostname must be an object")
    if spec.get("kind") == "ours":
        sub = spec.get("sub")
        if not isinstance(sub, str) or not LABEL.match(sub):
            raise EntryError("hostname.sub is not a plain label")
        return f"{sub}.{zones.platform_zone}"
    if spec.get("kind") == "theirs":
        fqdn = spec.get("fqdn")
        if not is_fqdn(fqdn):
            raise EntryError("hostname.fqdn is not a plain name")
        for domain in zones.owned_domains:
            if fqdn == domain or fqdn.endswith("." + domain):
                raise EntryError("hostname.fqdn is inside a domain the estate owns")
        return str(fqdn)
    raise EntryError("hostname.kind must be ours or theirs")


def live_colour(descriptor: Dict[str, Any]) -> str:
    """The colour the name is served from: the descriptor's `live`, and `a` when it has none."""
    live = descriptor.get("live", "a")
    if not isinstance(live, str) or live not in LIVE_COLOURS:
        raise EntryError("live must be a or b")
    return live


def backend_of(descriptor: Dict[str, Any], zones: Zones) -> str:
    ip = descriptor.get("appHostIp")
    try:
        address = ipaddress.IPv4Address(ip) if isinstance(ip, str) else None
    except ValueError:
        address = None
    if address is None or not any(address in network for network in PRIVATE_NETWORKS):
        raise EntryError("appHostIp must be a private IPv4 address")
    # Private is not enough: the edge's own address answers with Caddy's metrics.
    if str(address) not in zones.app_hosts:
        raise EntryError("appHostIp is not the tenant address of an app host")
    live = live_colour(descriptor)
    ports = descriptor.get("ports")
    if not isinstance(ports, dict) or live not in ports:
        raise EntryError(f"ports.{live} is missing")
    port = ports[live]
    if not isinstance(port, int) or isinstance(port, bool) or not MIN_PORT <= port <= MAX_PORT:
        raise EntryError(f"ports.{live} must be a whole number from 40000 to 40999")
    return f"{address}:{port}"


def claim_of(slug: str, descriptor: Dict[str, Any], zones: Zones) -> Claim:
    """Everything the edge needs from a descriptor, or a refusal naming the field."""
    if descriptor.get("slug") != slug:
        raise EntryError("descriptor slug does not match the slug it is published under")
    hostname = served_hostname(descriptor, zones)
    if descriptor.get("siteUrl") not in (f"https://{hostname}", f"https://{hostname}/"):
        raise EntryError("siteUrl must be exactly https:// and the served hostname")
    upstream = backend_of(descriptor, zones)
    if not ROUTE_LINE.match(f"{hostname} {upstream}"):
        raise EntryError("hostname or backend has a shape no route may carry")
    live = live_colour(descriptor)
    # backend_of has already checked that ports[live] is a whole number in the range.
    return Claim(slug, hostname, upstream, live, descriptor["ports"][live], media_shape(descriptor))


def media_shape(descriptor: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """The (folder, bucket) a descriptor names, or None when it names no media. Only the shape is checked
    here; the bucket must also be one this edge serves, which `media_line` checks at publish."""
    if "media" not in descriptor:
        return None
    spec = descriptor["media"]
    if not isinstance(spec, dict) or set(spec) != {"folder", "bucket"}:
        raise EntryError("media must be an object with folder and bucket")
    folder, bucket = spec["folder"], spec["bucket"]
    if not isinstance(folder, str) or not FOLDER.match(folder):
        raise EntryError("media.folder is not a media folder")
    if not isinstance(bucket, str) or not BUCKET.match(bucket):
        raise EntryError("media.bucket is not a bucket name")
    return folder, bucket


def load_shards(path: str) -> Dict[str, str]:
    """The media buckets this edge serves, each with its shard name: {"bucket": "shard", ...}, rendered from
    media.ts. Read only when a descriptor names media. A missing or unusable file is the host's fault (exit 3);
    an empty one is a refusal of the descriptor (`media_line`)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            body = handle.read(STDIN_LIMIT + 1)
    except OSError:
        raise HostError("media shards file is missing or unreadable") from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
        raise HostError("media shards file is not a file that only root can write")
    if len(body) > STDIN_LIMIT:
        raise HostError("media shards file is not usable")
    try:
        raw = json.loads(body.decode("utf-8"))
    except ValueError:
        raise HostError("media shards file is not usable") from None
    if not isinstance(raw, dict):
        raise HostError("media shards file is not usable")
    shards: Dict[str, str] = {}
    for bucket, shard in raw.items():
        if not BUCKET.match(bucket) or not isinstance(shard, str) or not SHARD.match(shard):
            raise HostError("media shards file is not usable")
        if shard in shards.values():
            raise HostError("media shards file is not usable")
        shards[bucket] = shard
    return shards


def media_line(media: Tuple[str, str], shards: Mapping[str, str]) -> Tuple[str, str]:
    """(folder, shard) for a descriptor's media, or a refusal that names why nothing is written."""
    folder, bucket = media
    if not shards:
        raise EntryError("no media shard is set up on this edge; nothing written")
    if bucket not in shards:
        raise EntryError("the media bucket is not one this edge serves; nothing written")
    return folder, shards[bucket]


def stored_claims(directory: str, zones: Zones, *, skip: Optional[str] = None) -> List[Claim]:
    """The claims of every descriptor file that holds a valid one, by file name. Others hold none."""
    claims: List[Claim] = []
    for name in sorted(os.listdir(directory)):
        slug = name[: -len(".json")]
        if not name.endswith(".json") or name.startswith(".") or slug == skip:
            continue
        try:
            with open(os.path.join(directory, name), "rb") as handle:
                raw = json.loads(handle.read(STDIN_LIMIT + 1).decode("utf-8"))
            if isinstance(raw, dict) and SLUG.match(slug):
                claims.append(claim_of(slug, raw, zones))
        except (OSError, ValueError, EntryError):
            continue
    return claims


def contested(claims: Sequence[Claim], keys: Sequence[str] = ("hostname", "upstream")) -> set:
    """Slugs that share a hostname or a backend with another: the edge serves none of them. With `keys`
    set to ("folder",), the slugs that share a media folder; their sites' routes are not affected."""
    out = set()
    for key in keys:
        owners: Dict[str, List[str]] = {}
        for claim in claims:
            value = claim.media[0] if key == "folder" and claim.media is not None else getattr(claim, key, None)
            if value is None:
                continue
            owners.setdefault(value, []).append(claim.slug)
        for slugs in owners.values():
            if len(slugs) > 1:
                out.update(slugs)
    return out


def write_atomic(directory: str, name: str, body: bytes) -> str:
    """Write <name> by temporary file and rename, so a reader sees the old or the new file."""
    target = os.path.join(directory, name)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=f".{name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    return target


class _AdminConnection(http.client.HTTPConnection):
    """HTTP over Caddy's admin socket. The socket is a file only root can open; no address is listened on."""

    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self._path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def admin_request(
    method: str,
    path: str,
    body: Optional[bytes] = None,
    content_type: Optional[str] = None,
    timeout: float = ADMIN_READ_SECONDS,
) -> Tuple[int, bytes]:
    """One request to Caddy's admin socket: the status and the body. Any failure to get an answer is a ServeError."""
    connection = _AdminConnection(ADMIN_SOCKET, timeout)
    try:
        connection.request(method, path, body, {"Content-Type": content_type} if content_type else {})
        response = connection.getresponse()
        data = response.read(ADMIN_RESPONSE_LIMIT + 1)
    except (OSError, http.client.HTTPException):
        raise ServeError("Caddy's admin socket gave no answer") from None
    finally:
        connection.close()
    if len(data) > ADMIN_RESPONSE_LIMIT:
        raise ServeError("Caddy's admin socket gave an answer too large to read")
    return response.status, data


def served_routes() -> List[Dict[str, str]]:
    """The routes Caddy is serving now, one table per place the lookup appears in its configuration."""
    return served_tables(UPSTREAM_PLACEHOLDER)


def served_tables(destination: str) -> List[Dict[str, str]]:
    """The tables Caddy is serving for one destination, one per place its lookup appears in the configuration."""
    status, data = admin_request("GET", "/config/")
    if status != 200:
        raise ServeError(f"Caddy's admin socket answered {status} to a read of the configuration")
    try:
        config = json.loads(data.decode("utf-8"))
    except ValueError:
        raise ServeError("Caddy's configuration is not readable") from None
    tables: List[Dict[str, str]] = []
    pending: List[Any] = [config]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            if node.get("handler") == "map" and node.get("destinations") == [destination]:
                table: Dict[str, str] = {}
                for entry in node.get("mappings") or []:
                    outputs = entry.get("outputs") if isinstance(entry, dict) else None
                    key, value = (entry.get("input"), outputs[0]) if isinstance(outputs, list) and len(outputs) == 1 else (None, None)
                    # A shape this program never writes counts as a difference, never as a route.
                    table[key if isinstance(key, str) else "?"] = value if isinstance(value, str) else "?"
                tables.append(table)
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return tables


def is_served(expected: Dict[str, str]) -> bool:
    """True when every place Caddy looks a Host up holds exactly the expected routes, and there is one."""
    tables = served_routes()
    return bool(tables) and all(table == expected for table in tables)


def is_served_folders(expected: Dict[str, str], names_media: bool = False) -> bool:
    """True when the folder lookup is served as expected. A lookup that exists must hold exactly the
    expected folder lines, in full. A lookup that is absent is accepted, whatever the stored folders are,
    unless the call itself names media: then Caddy must have the lookup it is asking it to serve."""
    tables = served_tables(MEDIA_PLACEHOLDER)
    if not tables:
        return not names_media
    return all(table == expected for table in tables)


def reload_caddy(
    expected: Dict[str, str], expected_folders: Optional[Dict[str, str]] = None, names_media: bool = False
) -> None:
    """Load the Caddyfile (which imports the routes file) and read the configuration back. Caddy adapts
    and starts the new one before it stops the old, so a configuration it refuses leaves the old
    serving; connections in flight finish on the servers they began on."""
    try:
        with open(CADDYFILE, "rb") as handle:
            text = handle.read(CADDYFILE_LIMIT + 1)
    except OSError:
        raise ServeError("the Caddyfile is missing or unreadable") from None
    if not text or len(text) > CADDYFILE_LIMIT:
        raise ServeError("the Caddyfile is empty or too large")
    status, data = admin_request("POST", "/load", text, "text/caddyfile", ADMIN_LOAD_SECONDS)
    if status != 200:
        detail = ""
        with contextlib.suppress(ValueError, AttributeError):
            detail = str(json.loads(data.decode("utf-8")).get("error", ""))[:300]
        raise ServeError(f"Caddy refused the configuration (HTTP {status}) {detail}".rstrip())
    if not is_served(expected) or (
        expected_folders is not None and not is_served_folders(expected_folders, names_media)
    ):
        raise ServeError("Caddy took the configuration but is not serving the routes file")


def read_if_there(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


def write_routes(directory: str, routes_dir: str, zones: Zones, names_media: bool = False) -> None:
    """Write the routes file from the descriptors, then make Caddy serve it, or put the file back.

    Caddy reads the file only when it loads its configuration, so this does not return until it has
    been read back from Caddy. Caddy is asked first, so a run that cannot reach it writes nothing, and
    asked again before any load, so a run that finds the file already served reloads nothing and a run
    that finds it written and not served (the one before it died between the two) serves it.

    The folder lookup is read back only when the call names media or changes the folder file. A call
    that does neither is not blocked by a lookup Caddy does not have: it serves no media, as before.
    Any failure, a write included, puts all three files back as they were.
    """
    claims = stored_claims(directory, zones)
    refused = contested(claims)
    kept = [c for c in claims if c.slug not in refused]
    served = {c.hostname: c.upstream for c in kept}
    lines = sorted(f"{host} {upstream}" for host, upstream in served.items())
    if refused:
        print(f"routes: {len(refused)} descriptor(s) share a name or backend and are not served", file=sys.stderr)
    text = "\n".join([ROUTES_HEADER, *lines]) + "\n"
    colours = "\n".join([LIVE_COLOURS_HEADER, *sorted(live_line(c) for c in kept)]) + "\n"
    folders = folder_lines(claims, contested(claims, ("folder",)))
    folders_dir = os.path.join(MEDIA_DIR, FOLDERS_DIR_NAME)
    folder_text = "\n".join([ROUTES_HEADER, *sorted(f"{f} {s}" for f, s in folders.items())]) + "\n"
    target = os.path.join(routes_dir, ROUTES_NAME)
    live_target = os.path.join(routes_dir, LIVE_COLOURS_NAME)
    folder_target = os.path.join(folders_dir, FOLDER_MAP_NAME)
    before = read_if_there(target)
    before_live = read_if_there(live_target)
    before_folders = read_if_there(folder_target)
    # A host with no media and no folder file is written exactly as before: no file is made for it.
    folder_write = (bool(folders) or before_folders is not None) and before_folders != folder_text.encode("ascii")
    check_folders = names_media or folder_write
    already = is_served(served) and (not check_folders or is_served_folders(folders, names_media))
    try:
        if before != text.encode("ascii"):
            write_atomic(routes_dir, ROUTES_NAME, text.encode("ascii"))
        if before_live != colours.encode("ascii"):
            write_atomic(routes_dir, LIVE_COLOURS_NAME, colours.encode("ascii"))
        if folder_write:
            write_atomic(folders_dir, FOLDER_MAP_NAME, folder_text.encode("ascii"))
        if already:
            return
        reload_caddy(served, folders if check_folders else None, names_media)
    except (OSError, ServeError):
        put_back(routes_dir, ROUTES_NAME, before)
        put_back(routes_dir, LIVE_COLOURS_NAME, before_live)
        put_back(folders_dir, FOLDER_MAP_NAME, before_folders)
        raise


def folder_lines(claims: Sequence[Claim], refused: set) -> Dict[str, str]:
    """folder -> shard for every stored tenant whose media is on this edge. A folder two tenants share is
    served to neither; a bucket this edge does not serve, or a shards file that is unusable, serves no folder
    and says so on stderr. None of these empties the routes."""
    media = [c for c in claims if c.media is not None]
    for claim in media:
        if claim.slug in refused:
            print(f"media: {claim.slug}'s folder is held by another tenant; not served", file=sys.stderr)
    media = [c for c in media if c.slug not in refused]
    if not media:
        return {}
    try:
        shards = load_shards(SHARDS_FILE)
    except HostError as error:
        print(f"media: {error}; no media folder is served", file=sys.stderr)
        shards = {}
    lines: Dict[str, str] = {}
    for claim in media:
        assert claim.media is not None
        folder, bucket = claim.media
        if bucket in shards:
            lines[folder] = shards[bucket]
        else:
            print(f"media: {claim.slug}'s bucket is not served; its folder is not served", file=sys.stderr)
    return lines


def live_line(claim: Claim) -> str:
    """One tenant's line in the live-colours file. The routed port is the port of the upstream that
    routes.map gives the name; the live port is the descriptor's port for the live colour."""
    routed = claim.upstream.rsplit(":", 1)[1]
    return f"{claim.hostname} {claim.live} {routed} {claim.live_port}"


def put_back(routes_dir: str, name: str, before: Optional[bytes]) -> None:
    """Restore one routes file as it was before the run: removed when it was absent."""
    with contextlib.suppress(OSError):
        if before is None:
            os.unlink(os.path.join(routes_dir, name))
        else:
            write_atomic(routes_dir, name, before)


def descriptor_files(directory: str) -> Dict[str, bytes]:
    held: Dict[str, bytes] = {}
    for name in os.listdir(directory):
        if name.endswith(".json") and not name.startswith("."):
            with open(os.path.join(directory, name), "rb") as handle:
                held[name] = handle.read()
    return held


def put_descriptors_back(directory: str, held: Dict[str, bytes]) -> None:
    now = descriptor_files(directory)
    for name in now.keys() - held.keys():
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(directory, name))
    for name, body in held.items():
        if now.get(name) != body:
            write_atomic(directory, name, body)


@contextlib.contextmanager
def locked(directory: str) -> Iterator[None]:
    """One writer at a time, so a check and the write it allows cannot interleave with another's.

    Held until Caddy has been read back, so a second run starts from what the first left served. A
    run that fails on the host leaves the descriptors as it found them; one that is killed leaves
    what it had written, and the next run's own check against Caddy mends it.
    """
    fd = os.open(os.path.join(directory, LOCK_NAME), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        held = descriptor_files(directory)
        try:
            yield
        except (HostError, OSError):
            with contextlib.suppress(OSError):
                put_descriptors_back(directory, held)
            raise
    finally:
        os.close(fd)


def stored_form(descriptor: Dict[str, Any]) -> Dict[str, Any]:
    """Only what the edge reads. The file is world-readable, so the rest of a descriptor never lands."""
    spec = descriptor["hostname"]
    kept_host = {key: spec[key] for key in ("kind", "sub", "fqdn") if key in spec}
    # Colour a's port is kept whenever it is given; the live colour's port is always required by claim_of.
    ports: Dict[str, Any] = {"a": descriptor["ports"]["a"]} if "a" in descriptor["ports"] else {}
    out: Dict[str, Any] = {
        "kind": descriptor["kind"],
        "slug": descriptor["slug"],
        "siteUrl": descriptor["siteUrl"],
        "hostname": kept_host,
        "appHostIp": descriptor["appHostIp"],
        "ports": ports,
    }
    # `live` is kept only when the descriptor names it, so a descriptor without it stores as it always has.
    # Colour b's port is kept only when b is live: it is the one port the edge routes to.
    if "live" in descriptor:
        out["live"] = descriptor["live"]
    if descriptor.get("live") == "b":
        ports["b"] = descriptor["ports"]["b"]
    if isinstance(descriptor.get("version"), int) and not isinstance(descriptor.get("version"), bool):
        out["version"] = descriptor["version"]
    # Only the two facts the folder line is made from, and only when the descriptor names media.
    if "media" in descriptor:
        out["media"] = {"folder": descriptor["media"]["folder"], "bucket": descriptor["media"]["bucket"]}
    return out


def stored_media(directory: str, slug: str) -> Optional[Dict[str, str]]:
    """The media a slug's stored descriptor names, or None when it names none or is unreadable."""
    try:
        with open(os.path.join(directory, f"{slug}.json"), "rb") as handle:
            raw = json.loads(handle.read(STDIN_LIMIT + 1).decode("utf-8"))
        shape = media_shape(raw) if isinstance(raw, dict) else None
    except (OSError, ValueError, EntryError):
        return None
    if shape is None:
        return None
    return {"folder": shape[0], "bucket": shape[1]}


def publish(slug: str, descriptor: Dict[str, Any], directory: str, zones: Zones) -> None:
    claim = claim_of(slug, descriptor, zones)
    for other in stored_claims(directory, zones, skip=slug):
        if other.hostname == claim.hostname or other.upstream == claim.upstream:
            raise EntryError("hostname or backend is held by another tenant")
    if "media" in descriptor:
        # Checked now, so a refusal names it at publish; the folder line itself is written by write_routes.
        folder, bucket = claim.media or ("", "")
        line = media_line((folder, bucket), load_shards(SHARDS_FILE))
        for other in stored_claims(directory, zones, skip=slug):
            if other.media is not None and other.media[0] == line[0]:
                raise EntryError("media folder is held by another tenant")
        # Checked before anything is written: a media publish needs Caddy's folder lookup, and without
        # one its refusal names that reason and leaves this site's route, and Caddy, as they were.
        if not served_tables(MEDIA_PLACEHOLDER):
            raise HostError("Caddy serves no media lookup yet; nothing written")
    else:
        # A descriptor that names no media keeps the media already stored for the slug: absent means
        # unchanged, and only withdraw removes a folder line.
        held = stored_media(directory, slug)
        if held is not None:
            descriptor = {**descriptor, "media": held}
    body = json.dumps(stored_form(descriptor), separators=(",", ":"), sort_keys=True)
    write_atomic(directory, f"{slug}.json", body.encode("utf-8"))


def withdraw(slug: str, directory: str) -> None:
    """Remove <slug>.json. Removing a file that is not there is not an error."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(os.path.join(directory, f"{slug}.json"))


def log_request(verb: str, slug: str, code: int) -> None:
    """One syslog line for a request that came over ssh: the verb, the slug and the result, never a body."""
    syslog.openlog("branchleft-edge-entry", 0, syslog.LOG_AUTHPRIV)
    syslog.syslog(syslog.LOG_INFO, f"{verb} {slug} result={code}")


def main(
    argv: Sequence[str],
    *,
    stdin: BinaryIO,
    directory: str = DESCRIPTOR_DIR,
    routes_dir: str = ROUTES_DIR,
    zones_file: str = ZONES_FILE,
    environ: Optional[Mapping[str, str]] = None,
) -> int:
    if len(argv) == 2 and argv[1] == SERVE_FLAG:
        env = os.environ if environ is None else environ
        request = SSH_REQUEST.match(env.get("SSH_ORIGINAL_COMMAND", ""))
        if request is None:
            print(SSH_USAGE, file=sys.stderr)
            log_request("refused", "request", 2)
            return 2
        verb, slug = request.group(1), request.group(2)
        code = run(
            [argv[0], verb, slug],
            stdin=stdin,
            directory=directory,
            routes_dir=routes_dir,
            zones_file=zones_file,
        )
        log_request(verb, slug, code)
        return code
    return run(argv, stdin=stdin, directory=directory, routes_dir=routes_dir, zones_file=zones_file)


def run(
    argv: Sequence[str],
    *,
    stdin: BinaryIO,
    directory: str,
    routes_dir: str,
    zones_file: str,
) -> int:
    verb = argv[1] if len(argv) > 1 else ""
    if verb not in VERBS or len(argv) != (2 if verb == "routes" else 3):
        print(USAGE, file=sys.stderr)
        return 2
    try:
        zones = load_zones(zones_file, TARGETS_FILE)
        if verb == "publish":
            slug = validate_slug(argv[2])
            descriptor = read_descriptor(stdin)
            with locked(directory):
                publish(slug, descriptor, directory, zones)
                write_routes(directory, routes_dir, zones, names_media="media" in descriptor)
        elif verb == "withdraw":
            slug = validate_slug(argv[2])
            with locked(directory):
                withdraw(slug, directory)
                write_routes(directory, routes_dir, zones)
        else:
            with locked(directory):
                write_routes(directory, routes_dir, zones)
    except EntryError as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    except HostError as error:
        print(f"failed: {error}", file=sys.stderr)
        return 3
    except OSError as error:
        print(f"failed: {error.strerror or type(error).__name__}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv, stdin=sys.stdin.buffer))
