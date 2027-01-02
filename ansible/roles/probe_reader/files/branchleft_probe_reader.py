#!/usr/bin/python3
"""Report, for each Ghost site on this host, whether it is healthy, its version and its image.

Two commands, run by two different systemd units so that no process holds both a way to ask
the container runtime and a way to be asked over the network:

    collect  runs as root with no network. It asks the Docker socket (GET only, two fixed
             paths) which running containers are a site's Ghost, and replaces one snapshot
             file with what it found.
    serve    runs as an unprivileged account with no Docker access. It answers
             GET /v1/sites/<uid> on one private address, from the snapshot plus a live probe
             of that site's own published port.

A site is named only by its numeric uid (the container's own user, 30000 to 30999). No name,
slug or address of a tenant is read from a record or written to a log.

The error count is not built yet. Every site answer says so (errors.available is false and
there is no count), and nothing in this program ever answers "no errors".
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import enum
import http.client
import http.server
import ipaddress
import json
import os
import re
import socket
import socketserver
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path

DEFAULT_SOCKET = "/var/run/docker.sock"
DEFAULT_SNAPSHOT = "/var/lib/branchleft/probe-reader/snapshot.json"
SNAPSHOT_SCHEMA = 1
# A snapshot older than this is not read: the reader answers "unavailable", never old facts.
DEFAULT_MAX_AGE_SECONDS = 60
# A snapshot dated this far ahead of the clock is a clock fault, not a fresh snapshot.
FUTURE_SLACK_SECONDS = 5

TENANT_UID_MIN = 30000
TENANT_UID_MAX = 30999
GHOST_CONTAINER_PORT = "2368/tcp"
SERVICE_LABEL = "com.docker.compose.service"
GHOST_SERVICES = {"ghost-a": "a", "ghost-b": "b"}

# Exactly the user a site's Ghost runs as: the same uid twice. \A and \Z, not ^ and $.
CONTAINER_USER = re.compile(r"\A(?P<uid>[0-9]{5}):(?P=uid)\Z")
IMAGE_DIGEST = re.compile(r"\A[^\s@]+@(?P<digest>sha256:[0-9a-f]{64})\Z")
GHOST_VERSION = re.compile(r"\A[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}(?:-[0-9A-Za-z.-]{1,32})?\Z")
CONTAINER_ID = re.compile(r"\A[0-9a-f]{64}\Z")
SITE_PATH = re.compile(r"\A/v1/sites/(?P<uid>[0-9]{5})\Z")
STATUS_PATH = "/v1/status"

# The only two things the collector may ask the Docker socket. Both are GET. Everything else,
# which includes every call that changes a container, is refused before a byte is sent.
LIST_PATH = "/containers/json?filters=" + urllib.parse.quote(
    json.dumps({"label": [SERVICE_LABEL]}, separators=(",", ":")), safe=""
)
INSPECT_PATH = re.compile(r"\A/containers/(?P<id>[0-9a-f]{64})/json\Z")

MAX_DOCKER_BODY = 8 * 1024 * 1024
MAX_GHOST_BODY = 64 * 1024
GHOST_TIMEOUT_SECONDS = 3.0
DOCKER_TIMEOUT_SECONDS = 10.0

# What a site answer says about errors until the error count is built. It carries no count and
# no list, so a reader of it cannot mistake it for "none".
ERRORS_UNAVAILABLE: dict[str, object] = {"available": False, "reason": "not-built"}


class Rule(enum.Enum):
    """Why something is refused. The text names the rule, never a value."""

    NOT_OBJECT = "expected an object"
    NOT_ARRAY = "expected an array"
    NOT_STRING = "expected a string"
    NOT_INTEGER = "expected an integer"
    PATH = "rule: a path the collector may not ask"
    NO_ANSWER = "the Docker socket did not answer"
    NOT_200 = "the Docker socket did not answer 200"
    TOO_LARGE = "the Docker answer is too large"
    NOT_JSON = "the Docker answer is not JSON"
    USER = "rule: the container's user is not one uid twice"
    UID = "rule: the uid is outside the tenant range"
    PORT_COUNT = "rule: not exactly one published Ghost port"
    PUBLISHED_ADDRESS = "rule: the published address is not private or loopback"
    SITE_ADDRESS = "rule: the site's address"
    SITE_UID = "rule: the site's uid"
    SITE_DIGEST = "rule: the site's digest"


class RefusedError(ValueError):
    """Something this program will not act on. The message names the rule, never a value."""

    def __init__(self, rule: Rule) -> None:
        super().__init__(rule.value)


class Unavailable(enum.Enum):
    """Why a snapshot cannot be used."""

    MISSING = "missing"
    UNREADABLE = "unreadable"
    SCHEMA = "schema"
    CLOCK = "clock"
    STALE = "stale"
    MALFORMED = "malformed"


class SnapshotUnavailableError(Exception):  # noqa: N818 (named for what it says)
    """The snapshot cannot be used, so the reader cannot answer for any site."""

    def __init__(self, reason: Unavailable) -> None:
        super().__init__(reason.value)


@dataclasses.dataclass(frozen=True)
class Site:
    """One running Ghost container of a site, as the collector read it."""

    uid: int
    colour: str
    running: bool
    image: str
    digest: str | None
    host_ip: str
    host_port: int

    def as_json(self) -> dict[str, object]:
        """Return the snapshot form of this site."""
        return {
            "uid": self.uid,
            "colour": self.colour,
            "running": self.running,
            "image": self.image,
            "digest": self.digest,
            "host_ip": self.host_ip,
            "host_port": self.host_port,
        }


def as_dict(value: object) -> dict[str, object]:
    """Return value as a JSON object.

    Raises:
        RefusedError: the value is not an object.
    """
    if not isinstance(value, dict):
        raise RefusedError(Rule.NOT_OBJECT)
    return {str(key): item for key, item in value.items()}


def as_list(value: object) -> list[object]:
    """Return value as a JSON array.

    Raises:
        RefusedError: the value is not an array.
    """
    if not isinstance(value, list):
        raise RefusedError(Rule.NOT_ARRAY)
    return list(value)


def as_str(value: object) -> str:
    """Return value as a string.

    Raises:
        RefusedError: the value is not a string.
    """
    if not isinstance(value, str):
        raise RefusedError(Rule.NOT_STRING)
    return value


def as_int(value: object) -> int:
    """Return value as an integer (a boolean is not one).

    Raises:
        RefusedError: the value is not an integer.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise RefusedError(Rule.NOT_INTEGER)
    return value


def address_allowed(text: str) -> bool:
    """Return whether text is a literal IPv4 address in loopback or a private range.

    A name, a wildcard (0.0.0.0), an IPv6 address and every public address are refused.
    """
    try:
        address = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    if address.is_unspecified or address.is_multicast:
        return False
    return address.is_loopback or any(
        address in ipaddress.IPv4Network(block)
        for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    )


# ---------------------------------------------------------------------------------------------
# The collector: the Docker socket, read only.
# ---------------------------------------------------------------------------------------------


class _UnixConnection(http.client.HTTPConnection):
    """An HTTP connection to a unix socket path."""

    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        """Connect to the socket path."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


def docker_get(socket_path: str, path: str) -> object:
    """GET one of the two allowed paths from the Docker socket and return the parsed JSON.

    Raises:
        RefusedError: the path is not one of the two allowed, the daemon did not answer 200,
            or the answer is too large or not JSON.
    """
    if path != LIST_PATH and INSPECT_PATH.match(path) is None:
        raise RefusedError(Rule.PATH)
    connection = _UnixConnection(socket_path, DOCKER_TIMEOUT_SECONDS)
    try:
        connection.request("GET", path, headers={"Host": "docker"})
        response = connection.getresponse()
        body = response.read(MAX_DOCKER_BODY + 1)
    except (OSError, http.client.HTTPException) as error:
        raise RefusedError(Rule.NO_ANSWER) from error
    finally:
        connection.close()
    if response.status != http.client.OK:
        raise RefusedError(Rule.NOT_200)
    if len(body) > MAX_DOCKER_BODY:
        raise RefusedError(Rule.TOO_LARGE)
    try:
        return json.loads(body)
    except ValueError as error:
        raise RefusedError(Rule.NOT_JSON) from error


def site_from_inspect(document: object) -> Site | None:
    """Return the site a container inspection describes, or None when it is not a site's Ghost.

    Raises:
        RefusedError: the container is labelled as a Ghost service but is not one a site may
            run: the wrong user, no single published Ghost port, or a port on a public address.
    """
    top = as_dict(document)
    config = as_dict(top.get("Config"))
    labels = as_dict(config.get("Labels"))
    service = labels.get(SERVICE_LABEL)
    if not isinstance(service, str) or service not in GHOST_SERVICES:
        return None
    user = CONTAINER_USER.match(as_str(config.get("User")))
    if user is None:
        raise RefusedError(Rule.USER)
    uid = int(user.group("uid"))
    if not TENANT_UID_MIN <= uid <= TENANT_UID_MAX:
        raise RefusedError(Rule.UID)
    bindings = as_list(
        as_dict(as_dict(top.get("HostConfig")).get("PortBindings")).get(GHOST_CONTAINER_PORT)
    )
    if len(bindings) != 1:
        raise RefusedError(Rule.PORT_COUNT)
    binding = as_dict(bindings[0])
    host_ip = as_str(binding.get("HostIp"))
    port_text = as_str(binding.get("HostPort"))
    if re.fullmatch(r"[0-9]{1,5}", port_text) is None:
        raise RefusedError(Rule.PUBLISHED_ADDRESS)
    host_port = int(port_text)
    if not address_allowed(host_ip) or not 1 <= host_port <= 65535:
        raise RefusedError(Rule.PUBLISHED_ADDRESS)
    state = as_dict(top.get("State"))
    running = state.get("Running") is True and state.get("Restarting") is not True
    image = as_str(config.get("Image"))
    pinned = IMAGE_DIGEST.match(image)
    return Site(
        uid=uid,
        colour=GHOST_SERVICES[service],
        running=running,
        image=image,
        digest=pinned.group("digest") if pinned else None,
        host_ip=host_ip,
        host_port=host_port,
    )


def collect_sites(socket_path: str) -> tuple[list[Site], list[str]]:
    """Return the sites running on this host, and one refusal line per container refused.

    Raises:
        RefusedError: the Docker socket cannot be read, so nothing can be said about any site.
    """
    sites: list[Site] = []
    refusals: list[str] = []
    for entry in as_list(docker_get(socket_path, LIST_PATH)):
        container = as_str(as_dict(entry).get("Id"))
        if CONTAINER_ID.match(container) is None:
            refusals.append("a container: refused (rule: its id)")
            continue
        try:
            site = site_from_inspect(docker_get(socket_path, f"/containers/{container}/json"))
        except RefusedError as error:
            refusals.append(f"a container: refused ({error})")
            continue
        if site is not None:
            sites.append(site)
    return sorted(sites, key=lambda item: (item.uid, item.colour)), refusals


def write_atomically(path: Path, text: str) -> None:
    """Replace path with text in one rename, so a reader never sees a partial file."""
    handle_fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".branchleft-probe-")
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o644)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


def render_snapshot(sites: list[Site], now: int) -> str:
    """Return the snapshot file's text."""
    return json.dumps(
        {
            "schema": SNAPSHOT_SCHEMA,
            "collected_at": now,
            "sites": [site.as_json() for site in sites],
        },
        indent=1,
        sort_keys=True,
    )


def run_collect(socket_path: str, output: Path, now: int) -> int:
    """Write one snapshot. Return 0, or 1 when a container was refused or the socket failed.

    A failed read writes nothing: the old snapshot ages out, and the reader says unavailable.
    """
    try:
        sites, refusals = collect_sites(socket_path)
    except RefusedError as error:
        print(f"collect failed: {error}", file=sys.stderr)
        return 1
    write_atomically(output, render_snapshot(sites, now))
    for refusal in refusals:
        print(refusal, file=sys.stderr)
    return 1 if refusals else 0


# ---------------------------------------------------------------------------------------------
# The reader: the snapshot, and a live look at each site's own port.
# ---------------------------------------------------------------------------------------------


def parse_site(value: object) -> Site:
    """Return one site from a snapshot entry.

    Raises:
        RefusedError: the entry is not shaped as the collector writes it.
    """
    entry = as_dict(value)
    digest = entry.get("digest")
    host_ip = as_str(entry.get("host_ip"))
    host_port = as_int(entry.get("host_port"))
    uid = as_int(entry.get("uid"))
    if not address_allowed(host_ip) or not 1 <= host_port <= 65535:
        raise RefusedError(Rule.SITE_ADDRESS)
    if not TENANT_UID_MIN <= uid <= TENANT_UID_MAX:
        raise RefusedError(Rule.SITE_UID)
    if digest is not None and (
        not isinstance(digest, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None
    ):
        raise RefusedError(Rule.SITE_DIGEST)
    return Site(
        uid=uid,
        colour=as_str(entry.get("colour")),
        running=entry.get("running") is True,
        image=as_str(entry.get("image")),
        digest=digest,
        host_ip=host_ip,
        host_port=host_port,
    )


def check_fresh(document: dict[str, object], now: float, max_age: int) -> None:
    """Refuse a snapshot that is the wrong schema, from the future, or too old.

    Raises:
        SnapshotUnavailableError: the snapshot is not one to answer from.
    """
    if document.get("schema") != SNAPSHOT_SCHEMA:
        raise SnapshotUnavailableError(Unavailable.SCHEMA)
    try:
        collected = as_int(document.get("collected_at"))
    except RefusedError as error:
        raise SnapshotUnavailableError(Unavailable.MALFORMED) from error
    if collected > now + FUTURE_SLACK_SECONDS:
        raise SnapshotUnavailableError(Unavailable.CLOCK)
    if now - collected > max_age:
        raise SnapshotUnavailableError(Unavailable.STALE)


def load_snapshot(path: Path, now: float, max_age: int) -> list[Site]:
    """Return the sites in a fresh snapshot.

    Raises:
        SnapshotUnavailableError: the file is missing, unreadable, not the schema this program
            writes, older than max_age, dated in the future, or holds a site entry that is not
            shaped as the collector writes it.
    """
    try:
        document = as_dict(json.loads(path.read_text(encoding="utf-8")))
    except FileNotFoundError as error:
        raise SnapshotUnavailableError(Unavailable.MISSING) from error
    except (OSError, ValueError) as error:
        raise SnapshotUnavailableError(Unavailable.UNREADABLE) from error
    check_fresh(document, now, max_age)
    try:
        return [parse_site(item) for item in as_list(document.get("sites"))]
    except RefusedError as error:
        raise SnapshotUnavailableError(Unavailable.MALFORMED) from error


Fetch = Callable[[str, int, str], "tuple[int, bytes] | None"]


def http_get(host: str, port: int, path: str) -> tuple[int, bytes] | None:
    """GET path from a site's own published port. Return (status, body), or None on any failure.

    Redirects are never followed: a redirect can point anywhere, so it is just a status that is
    not 200. The forwarded-protocol header is the one Ghost's own healthcheck sends, without
    which Ghost redirects every request forever.
    """
    connection = http.client.HTTPConnection(host, port, timeout=GHOST_TIMEOUT_SECONDS)
    try:
        connection.request("GET", path, headers={"X-Forwarded-Proto": "https"})
        response = connection.getresponse()
        return response.status, response.read(MAX_GHOST_BODY)
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def reported_version(fetch: Fetch, site: Site) -> str | None:
    """Return the version Ghost itself reports on its admin site endpoint, or None."""
    answer = fetch(site.host_ip, site.host_port, "/ghost/api/admin/site/")
    if answer is None or answer[0] != http.client.OK:
        return None
    try:
        version = as_dict(as_dict(json.loads(answer[1])).get("site")).get("version")
    except (ValueError, RefusedError):
        return None
    if isinstance(version, str) and GHOST_VERSION.match(version):
        return version
    return None


def read_site(
    uid: int, sites: list[Site], fetch: Fetch, now: float
) -> tuple[int, dict[str, object]]:
    """Return (HTTP status, body) for one site's answer."""
    matching = [site for site in sites if site.uid == uid]
    if not matching:
        return http.HTTPStatus.NOT_FOUND, {"error": "unknown-site"}
    if len(matching) > 1:
        return http.HTTPStatus.CONFLICT, {"error": "ambiguous-site"}
    site = matching[0]
    front = fetch(site.host_ip, site.host_port, "/")
    healthy = site.running and front is not None and front[0] == http.client.OK
    return http.HTTPStatus.OK, {
        "contract": 1,
        "uid": uid,
        "healthy": healthy,
        "version": reported_version(fetch, site) if healthy else None,
        "digest": site.digest,
        "image": site.image,
        "observed_at": int(now),
        "errors": dict(ERRORS_UNAVAILABLE),
    }


def parse_since(query: str) -> bool:
    """Return whether the query is empty or exactly one since=<seconds> parameter."""
    if not query:
        return True
    parsed = urllib.parse.parse_qs(query, keep_blank_values=True, strict_parsing=False)
    values = parsed.get("since", [])
    return (
        list(parsed) == ["since"]
        and len(values) == 1
        and re.fullmatch(r"[0-9]{1,12}", values[0]) is not None
    )


@dataclasses.dataclass(frozen=True)
class ReaderConfig:
    """What one running reader needs."""

    snapshot: Path
    max_age: int
    fetch: Fetch
    clock: Callable[[], float]


def make_handler(config: ReaderConfig) -> type[http.server.BaseHTTPRequestHandler]:
    """Return the request handler class for one reader."""

    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 10
        server_version = "branchleft-probe-reader"
        sys_version = ""

        def _send(self, status: int, body: dict[str, object]) -> None:
            payload = json.dumps(body, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:  # noqa: N802 (the name http.server calls)
            """Answer one GET."""
            parts = urllib.parse.urlsplit(self.path)
            site_match = SITE_PATH.match(parts.path)
            if parts.path != STATUS_PATH and site_match is None:
                self._send(http.HTTPStatus.NOT_FOUND, {"error": "not-found"})
                return
            if not parse_since(parts.query):
                self._send(http.HTTPStatus.BAD_REQUEST, {"error": "bad-query"})
                return
            now = config.clock()
            try:
                sites = load_snapshot(config.snapshot, now, config.max_age)
            except SnapshotUnavailableError as error:
                self._send(
                    http.HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": "snapshot-unavailable", "reason": str(error)},
                )
                return
            if site_match is None:
                self._send(http.HTTPStatus.OK, {"contract": 1, "sites": len(sites)})
                return
            status, body = read_site(int(site_match.group("uid")), sites, config.fetch, now)
            self._send(status, body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            """Write nothing: a request line names a site's uid, and the journal holds no ids."""

    return Handler


class PrivateServer(http.server.ThreadingHTTPServer):
    """A threading HTTP server that does not look its own address up in DNS when it binds.

    The standard bind asks the resolver for the address's name, and the reader's unit allows no
    traffic to a resolver.
    """

    daemon_threads = True

    def server_bind(self) -> None:
        """Bind, and name the server by its address."""
        socketserver.TCPServer.server_bind(self)
        self.server_name = str(self.server_address[0])
        self.server_port = int(self.server_address[1])


def listen_address_ok(text: str) -> bool:
    """Return whether text is an address the reader may listen on: private or loopback only."""
    return address_allowed(text)


def run_serve(listen_address: str, port: int, config: ReaderConfig) -> int:
    """Serve until stopped. Return 2 when the listen address is refused.

    The address check is the first thing done, before a socket exists.
    """
    if not listen_address_ok(listen_address):
        print(
            "serve refused: rule: the listen address is not a private or loopback address",
            file=sys.stderr,
        )
        return 2
    server = PrivateServer((listen_address, port), make_handler(config))
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()
    return 0


def main(argv: list[str]) -> int:
    """Run one of the two commands."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("collect", help="write one snapshot from the Docker socket")
    collect.add_argument("--docker-socket", default=DEFAULT_SOCKET)
    collect.add_argument("--output", type=Path, default=Path(DEFAULT_SNAPSHOT))
    serve = commands.add_parser("serve", help="answer site reads on one private address")
    serve.add_argument("--listen-address", required=True)
    serve.add_argument("--port", type=int, required=True)
    serve.add_argument("--snapshot", type=Path, default=Path(DEFAULT_SNAPSHOT))
    serve.add_argument("--max-age", type=int, default=DEFAULT_MAX_AGE_SECONDS)
    args = parser.parse_args(argv)
    if args.command == "collect":
        return run_collect(args.docker_socket, args.output, int(time.time()))
    config = ReaderConfig(
        snapshot=args.snapshot, max_age=args.max_age, fetch=http_get, clock=time.time
    )
    return run_serve(args.listen_address, args.port, config)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
