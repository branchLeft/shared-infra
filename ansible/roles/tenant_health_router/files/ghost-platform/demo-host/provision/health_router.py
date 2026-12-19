#!/usr/bin/env python3
"""One demo slot's health router, run by the static `branchleft-health-router@<slot>` unit.

Answers the edge's colour-named check on the slot's one loopback health port
from that colour's drain sidecar, over a unix socket, and relays that colour's
`/metrics` through the same path. See health_router.md.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import http.server
import ipaddress
import os
import re
import socket
import stat
import sys
import threading
import time
from typing import Any, Callable, Iterator, Sequence

# Mirrors render_demo_edge.py. Duplicated rather than imported: this file is
# installed alone on the demo host. test_health_router.py fails if either
# copy drifts from its source.
COLOURS: tuple[str, ...] = ("a", "b")
SLOT_NAMES: tuple[str, ...] = tuple(str(n) for n in range(7))
EDGE_ADDR = "127.0.0.1"
APP_PORT_BASE = 9300
HEALTH_PORT_BASE = 10100
COLOUR_HEADER = "X-Colour-Upstream"
HEALTH_URI = "/healthz"
# The one other path the router serves: the named colour's own sidecar `/metrics`,
# relayed whole. It is the only way a host's version reading leaves its colour.
METRICS_URI = "/metrics"

ROUTER_USER = "demo-router"
ROUTER_UID = 30008
SOCKET_ROOT = "/var/lib/branchleft/demo-router"
SOCKET_NAME = "health.sock"
SOCKET_DIR_MODE = 0o700

# The whole exchange with a sidecar (connect, send, read), not each receive.
BACKEND_TIMEOUT_SECONDS = 1.5
# A `/metrics` answer waits on the sidecar's own probe of Ghost (2 s by default).
METRICS_TIMEOUT_SECONDS = 3.5
CLIENT_TIMEOUT_SECONDS = 3.0
MAX_BACKEND_RESPONSE_BYTES = 8192
# A sidecar's `/metrics` is a dozen short lines. The body limit is the collector's
# own (`MAX_SCRAPE_CHARS`): a longer answer is refused, never cut.
MAX_METRICS_HEAD_BYTES = 4096
MAX_METRICS_BODY_BYTES = 16 * 1024
METRICS_CONTENT_TYPE = "text/plain; version=0.0.4"
# Concurrent client connections. One slot's edge check is a handful per
# second, so this is generous; it bounds threads, not throughput.
MAX_CONNECTIONS = 32
REFUSAL = b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
STATUS_LINE = re.compile(rb"\AHTTP/1\.[01] ([0-9]{3}) ")


class SocketRefused(Exception):
    """The socket, or a directory on the way to it, is not what the router
    will trust. Always answered 503, never repaired."""


def slot_app_port(slot: str, colour: str) -> int:
    return APP_PORT_BASE + int(slot) * 2 + (1 if colour == "b" else 0)


def slot_health_port(slot: str) -> int:
    return HEALTH_PORT_BASE + int(slot)


def colour_by_upstream(slot: str) -> dict[str, str]:
    """The only header values this router accepts, each naming one colour.
    The colour is looked up whole; nothing in the header is ever parsed into
    a path."""
    return {f"{EDGE_ADDR}:{slot_app_port(slot, colour)}": colour for colour in COLOURS}


def socket_path(root: str, slot: str, colour: str) -> str:
    if slot not in SLOT_NAMES or colour not in COLOURS:
        raise ValueError(f"unknown slot or colour: {slot!r} {colour!r}")
    return os.path.join(root, slot, colour, SOCKET_NAME)


def _open_dir(name: str, parent_fd: int | None) -> int:
    """Opens one directory without following a symlink, relative to
    `parent_fd` when given. The returned descriptor names the directory
    object itself: renaming or replacing the directory afterwards does not
    change what it refers to."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        raise SocketRefused(f"{name} cannot be opened as a directory ({exc.strerror})") from exc


def _require_trusted(fd: int, label: str, owner_uid: int) -> None:
    """A directory whose entries only root or the router can change. Whoever
    can write one can rename what is inside it, so it must be neither group
    nor world writable."""
    st = os.fstat(fd)
    if st.st_uid not in (0, owner_uid) or st.st_mode & 0o022:
        raise SocketRefused(f"{label} is writable by someone other than root or the router")


def _require_private(fd: int, label: str, owner_uid: int) -> None:
    st = os.fstat(fd)
    if st.st_uid != owner_uid:
        raise SocketRefused(f"{label} is owned by uid {st.st_uid}, expected {owner_uid}")
    if stat.S_IMODE(st.st_mode) != SOCKET_DIR_MODE:
        raise SocketRefused(f"{label} has mode {oct(stat.S_IMODE(st.st_mode))}, expected 0o700")


def _pinned_path(colour_fd: int, name: str, fallback: str) -> str:
    """A path that reaches `name` inside the directory `colour_fd` holds
    open, however that directory is later renamed. Linux resolves it through
    /proc; the router only runs on Linux, and other systems (a developer's
    machine) get the plain path."""
    if sys.platform == "linux":
        return f"/proc/self/fd/{colour_fd}/{name}"
    return fallback


@contextlib.contextmanager
def pinned_socket(root: str, slot: str, colour: str, owner_uid: int) -> Iterator[str]:
    """Yields the colour's socket path once every link of it has been checked,
    or raises. Checked on every request. Each directory is opened once, the
    next relative to it, and the path yielded goes through the last
    descriptor, so a rename between check and connect cannot redirect it.
    See health_router.md ("How the check and the connect stay one")."""
    plain = socket_path(root, slot, colour)
    root = os.path.normpath(root)
    fds: list[int] = []
    try:
        parent_fd = _open_dir(os.path.dirname(root), None)
        fds.append(parent_fd)
        _require_trusted(parent_fd, os.path.dirname(root), owner_uid)
        root_fd = _open_dir(os.path.basename(root), parent_fd)
        fds.append(root_fd)
        _require_trusted(root_fd, root, owner_uid)
        slot_fd = _open_dir(slot, root_fd)
        fds.append(slot_fd)
        _require_private(slot_fd, os.path.join(root, slot), owner_uid)
        colour_fd = _open_dir(colour, slot_fd)
        fds.append(colour_fd)
        _require_private(colour_fd, os.path.join(root, slot, colour), owner_uid)
        try:
            st = os.stat(SOCKET_NAME, dir_fd=colour_fd, follow_symlinks=False)
        except OSError as exc:
            raise SocketRefused(f"{plain} cannot be inspected ({exc.strerror})") from exc
        if not stat.S_ISSOCK(st.st_mode):
            raise SocketRefused(f"{plain} is not a socket")
        if st.st_uid != owner_uid:
            raise SocketRefused(f"{plain} is owned by uid {st.st_uid}, expected {owner_uid}")
        yield _pinned_path(colour_fd, SOCKET_NAME, plain)
    finally:
        for fd in fds:
            os.close(fd)


def verify_socket(root: str, slot: str, colour: str, owner_uid: int) -> str:
    """Runs every check `pinned_socket` runs and returns the plain path. For
    callers that only need the verdict; `decide` connects inside the block."""
    with pinned_socket(root, slot, colour, owner_uid):
        return socket_path(root, slot, colour)


def _ask_sidecar(path: str, uri: str, timeout: float, limit: int) -> bytes:
    """What the sidecar sent for `GET uri`, read until the connection closes or
    `limit` bytes. `timeout` bounds the whole exchange: a peer that drips a byte
    at a time cannot extend it."""
    request = f"GET {uri} HTTP/1.0\r\nHost: sidecar\r\nConnection: close\r\n\r\n".encode()
    deadline = time.monotonic() + timeout

    def remaining() -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("sidecar did not answer within the deadline")
        return left

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(remaining())
        conn.connect(path)
        conn.settimeout(remaining())
        conn.sendall(request)
        received = b""
        while len(received) < limit:
            conn.settimeout(remaining())
            chunk = conn.recv(1024)
            if not chunk:
                break
            received += chunk
            if uri == HEALTH_URI and b"\r\n" in received:
                break
    return received


def _status_of(received: bytes) -> int:
    match = STATUS_LINE.match(received)
    if match is None:
        raise OSError("sidecar answered something that is not an HTTP status line")
    return int(match.group(1))


def sidecar_status(path: str, timeout: float = BACKEND_TIMEOUT_SECONDS) -> int:
    """The HTTP status the sidecar answered on `path`. Any failure to ask or
    to understand the answer is an exception, never a status."""
    return _status_of(_ask_sidecar(path, HEALTH_URI, timeout, MAX_BACKEND_RESPONSE_BYTES))


def sidecar_metrics(path: str, timeout: float = METRICS_TIMEOUT_SECONDS) -> tuple[int, bytes]:
    """The status and the whole body the sidecar answered on `GET /metrics`.
    Anything that is not one complete, undecorated answer is an exception: a
    transfer encoding the router does not decode, a length that disagrees with
    the body, an answer past the limits, or a body that is not UTF-8 text."""
    received = _ask_sidecar(path, METRICS_URI, timeout, MAX_METRICS_HEAD_BYTES + MAX_METRICS_BODY_BYTES + 1)
    status = _status_of(received)
    head, separator, body = received.partition(b"\r\n\r\n")
    if not separator or len(head) > MAX_METRICS_HEAD_BYTES:
        raise OSError("sidecar answer has no complete head within the limit")
    if len(body) > MAX_METRICS_BODY_BYTES:
        raise OSError("sidecar answer is longer than the limit")
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        field = name.strip().lower()
        if field == b"transfer-encoding" or field == b"content-encoding":
            raise OSError("sidecar answer is encoded")
        if field == b"content-length" and value.strip() != str(len(body)).encode():
            raise OSError("sidecar answer is not the length it says")
    try:
        body.decode("utf-8")
    except UnicodeDecodeError:
        raise OSError("sidecar answer is not UTF-8 text") from None
    return status, body


def named_colour(slot: str, upstream_values: Sequence[str]) -> tuple[str | None, str]:
    """The one colour of this slot the header names, or None and why not."""
    if len(upstream_values) != 1:
        return None, "no single colour named"
    colour = colour_by_upstream(slot).get(upstream_values[0].strip())
    if colour is None:
        return None, "not a colour of this slot"
    return colour, ""


def decide(root: str, slot: str, owner_uid: int, upstream_values: Sequence[str]) -> tuple[int, str]:
    """The router's whole decision for one check: (status, reason). 200 only
    when exactly one header names a colour of this slot and that colour's
    sidecar, reached over its own verified socket, answered 200."""
    colour, why = named_colour(slot, upstream_values)
    if colour is None:
        return 503, why
    try:
        with pinned_socket(root, slot, colour, owner_uid) as path:
            status = sidecar_status(path)
    except (SocketRefused, OSError) as exc:
        return 503, f"colour {colour} unreachable: {exc}"
    if status != 200:
        return 503, f"colour {colour} sidecar answered {status}"
    return 200, f"colour {colour} healthy"


def relay_metrics(
    root: str, slot: str, owner_uid: int, upstream_values: Sequence[str]
) -> tuple[int, str, bytes]:
    """The router's whole decision for one `/metrics` request: (status, reason,
    body). The body is the named colour's own sidecar text, only with a 200 that
    came over that colour's verified socket; every other outcome is a 503 with
    no body, for the same reasons `decide` gives."""
    colour, why = named_colour(slot, upstream_values)
    if colour is None:
        return 503, why, b""
    try:
        with pinned_socket(root, slot, colour, owner_uid) as path:
            status, body = sidecar_metrics(path)
    except (SocketRefused, OSError) as exc:
        return 503, f"colour {colour} unreachable: {exc}", b""
    if status != 200:
        return 503, f"colour {colour} sidecar answered {status}", b""
    return 200, f"colour {colour} metrics", body


def make_handler(root: str, slot: str, owner_uid: int) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        timeout = CLIENT_TIMEOUT_SECONDS

        def do_GET(self) -> None:  # noqa: N802 - http.server's naming
            if self.path not in (HEALTH_URI, METRICS_URI):
                self._reply(404, b"not found")
                return
            upstream = self.headers.get_all(COLOUR_HEADER) or []
            if self.path == METRICS_URI:
                status, reason, body = relay_metrics(root, slot, owner_uid, upstream)
                if status != 200:
                    sys.stderr.write(f"health_router slot {slot}: metrics 503 {reason}\n")
                    self._reply(status, b"unhealthy")
                else:
                    self._reply(status, body, METRICS_CONTENT_TYPE)
                return
            status, reason = decide(root, slot, owner_uid, upstream)
            if status != 200:
                sys.stderr.write(f"health_router slot {slot}: 503 {reason}\n")
            self._reply(status, b"ok" if status == 200 else b"unhealthy")

        def _reply(self, status: int, data: bytes, content_type: str = "text/plain") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return Handler


_Request = socket.socket | tuple[bytes, socket.socket]


class RouterServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *args: Any, max_connections: int = MAX_CONNECTIONS, **kwargs: Any) -> None:
        self.max_connections = max_connections
        self._in_flight = 0
        self._lock = threading.Lock()
        super().__init__(*args, **kwargs)

    @property
    def in_flight(self) -> int:
        with self._lock:
            return self._in_flight

    def process_request(self, request: _Request, client_address: object) -> None:
        """Past the cap a connection is answered 503 at once and closed,
        without a thread: the edge reads that as unhealthy, the same as any
        other failure here."""
        with self._lock:
            admitted = self._in_flight < self.max_connections
            if admitted:
                self._in_flight += 1
        if not admitted:
            assert isinstance(request, socket.socket)
            with contextlib.suppress(OSError):
                request.settimeout(0.1)
                request.sendall(REFUSAL)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._release()
            raise

    def process_request_thread(self, request: _Request, client_address: object) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release()

    def _release(self) -> None:
        with self._lock:
            self._in_flight -= 1


def make_server(
    slot: str,
    *,
    root: str = SOCKET_ROOT,
    owner_uid: int = ROUTER_UID,
    port: int | None = None,
    max_connections: int = MAX_CONNECTIONS,
) -> RouterServer:
    if slot not in SLOT_NAMES:
        raise ValueError(f"unknown slot {slot!r}")
    bind_port = slot_health_port(slot) if port is None else port
    handler = make_handler(root, slot, owner_uid)
    return RouterServer((EDGE_ADDR, bind_port), handler, max_connections=max_connections)


# Tenant mode: one tenant's app host, not a demo slot. The health port is the
# tenant's claim `port_health` (app_host_port + 2); colour a's Ghost is on
# app_host_port and colour b's on the next port. No slot table, no socket and
# no fixed uid: the caller names both ports and the process runs as whichever
# user it is given. Tenant mode answers `/healthz` only.
TENANT_HEALTH_OFFSET = 2
# Stand-in until the drain sidecar's design is settled (see the PR's open
# decisions): a colour is healthy when Ghost answers 200 on this path.
TENANT_PROBE_URI = "/"
MAX_PORT = 65535
TENANT_COLOUR_OFFSETS: dict[str, int] = {"a": 0, "b": 1}

Probe = Callable[[int], int]


def tenant_health_port(app_port: int) -> int:
    return app_port + TENANT_HEALTH_OFFSET


TENANT_BIND_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    # RFC 1918 private space, where the estate's addresses sit; loopback for a local check.
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
)


def tenant_bind_address(text: str) -> str:
    """The address tenant mode binds and the collector connects to: an RFC 1918 or
    loopback IPv4 address. Never 0.0.0.0, never a public or documentation address."""
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        raise ValueError(f"tenant bind address {text!r} is not an IPv4 address") from None
    if not any(ip in network for network in TENANT_BIND_NETWORKS):
        raise ValueError(f"tenant bind address {text!r} is not a private (RFC 1918) or loopback address")
    return str(ip)


def tenant_upstreams(app_port: int, bind_addr: str) -> dict[str, str]:
    """The only header values tenant mode accepts: each colour's own upstream as the
    collector sends it, `<bind address>:<colour's app port>`."""
    return {f"{bind_addr}:{app_port + offset}": colour for colour, offset in TENANT_COLOUR_OFFSETS.items()}


def probe_ghost(host: str, port: int) -> int:
    """The status Ghost answers on `GET TENANT_PROBE_URI` at `host:port`. Ghost is
    published on the host's private address only (tenant_entry binds it there), so
    `host` is the tenant bind address, never loopback. The request carries the
    header the tenant's own container healthcheck sends: Ghost redirects plain
    HTTP to HTTPS. Any failure to ask or to read the status line is an exception,
    never a status."""
    conn = http.client.HTTPConnection(host, port, timeout=BACKEND_TIMEOUT_SECONDS)
    try:
        conn.request("GET", TENANT_PROBE_URI, headers={"X-Forwarded-Proto": "https"})
        return conn.getresponse().status
    finally:
        conn.close()


def decide_tenant(app_port: int, bind_addr: str, probe: Probe, upstream_values: Sequence[str]) -> tuple[int, str]:
    """(status, reason) for one tenant `/healthz`: 200 only when exactly one header
    names a colour of this tenant and that colour's Ghost answered 200."""
    if len(upstream_values) != 1:
        return 503, "no single colour named"
    colour = tenant_upstreams(app_port, bind_addr).get(upstream_values[0].strip())
    if colour is None:
        return 503, "not a colour of this tenant"
    try:
        status = probe(app_port + TENANT_COLOUR_OFFSETS[colour])
    except (OSError, http.client.HTTPException) as exc:
        return 503, f"colour {colour} unreachable: {exc}"
    if status != 200:
        return 503, f"colour {colour} answered {status}"
    return 200, f"colour {colour} healthy"


def make_tenant_handler(app_port: int, bind_addr: str, probe: Probe) -> type[http.server.BaseHTTPRequestHandler]:
    class TenantHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        timeout = CLIENT_TIMEOUT_SECONDS

        def do_GET(self) -> None:  # noqa: N802 - http.server's naming
            if self.path != HEALTH_URI:
                self._reply(404, b"not found")
                return
            upstream = self.headers.get_all(COLOUR_HEADER) or []
            status, reason = decide_tenant(app_port, bind_addr, probe, upstream)
            if status != 200:
                sys.stderr.write(f"health_router tenant {app_port}: 503 {reason}\n")
            self._reply(status, b"ok" if status == 200 else b"unhealthy")

        def _reply(self, status: int, data: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return TenantHandler


def make_tenant_server(
    app_port: int,
    health_port: int,
    bind_addr: str,
    *,
    probe: Probe | None = None,
    port: int | None = None,
    max_connections: int = MAX_CONNECTIONS,
) -> RouterServer:
    if app_port < 1 or tenant_health_port(app_port) > MAX_PORT:
        raise ValueError(f"app port {app_port} leaves no room for its health port")
    if health_port != tenant_health_port(app_port):
        raise ValueError(f"health port {health_port} is not app port {app_port} + {TENANT_HEALTH_OFFSET}")
    bound = tenant_bind_address(bind_addr)
    bind_port = health_port if port is None else port
    # Ghost listens on the bind address only, so the default probe asks that address.
    ask: Probe = probe if probe is not None else (lambda ghost_port: probe_ghost(bound, ghost_port))
    handler = make_tenant_handler(app_port, bound, ask)
    return RouterServer((bound, bind_port), handler, max_connections=max_connections)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slot")
    parser.add_argument("--socket-root", default=SOCKET_ROOT)
    parser.add_argument("--owner-uid", type=int, default=ROUTER_UID)
    parser.add_argument("--tenant-app-port", type=int)
    parser.add_argument("--tenant-health-port", type=int)
    parser.add_argument("--tenant-bind")
    args = parser.parse_args(argv)
    if args.tenant_app_port is not None or args.tenant_health_port is not None or args.tenant_bind is not None:
        if (
            args.slot is not None
            or args.tenant_app_port is None
            or args.tenant_health_port is None
            or args.tenant_bind is None
        ):
            parser.error("tenant mode takes --tenant-app-port, --tenant-health-port and --tenant-bind, and no --slot")
        try:
            server = make_tenant_server(args.tenant_app_port, args.tenant_health_port, args.tenant_bind)
        except ValueError as exc:
            print(f"health_router: {exc}", file=sys.stderr)
            return 2
    else:
        if args.slot is None:
            parser.error("--slot is required (or the tenant ports)")
        if args.slot not in SLOT_NAMES:
            print(f"health_router: unknown slot {args.slot!r}", file=sys.stderr)
            return 2
        server = make_server(args.slot, root=args.socket_root, owner_uid=args.owner_uid)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
