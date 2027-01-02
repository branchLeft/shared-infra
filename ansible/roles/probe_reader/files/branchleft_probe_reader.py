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

The error count is the number of error-level log lines of a site's Ghost container since a window
start. The collector reads the container's log from the Docker socket (GET, one fixed path) and
keeps only the times of error-level lines, never any line's text. The reader answers a count only
when the log it read covers the whole window; every other case is "available": false with a
reason, and nothing in this program ever answers a count of 0 it did not read.
"""

from __future__ import annotations

import argparse
import calendar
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
SNAPSHOT_SCHEMA = 2
# Error-line times are kept for this long, and no longer: a window that starts before it is
# unavailable, so the snapshot stays small.
LOG_RETENTION_SECONDS = 86400
# A hard cap on the kept error times per site. Dropping one moves the retained start past it.
MAX_ERROR_STAMPS = 100_000
# Bunyan (the logger Ghost writes to stdout) names error as 50 and fatal as 60.
ERROR_LEVEL_MIN = 50
# json-file rotates only when the active file would pass max-size, so after any rotation a retained
# rotated file holds about max-size bytes of JSON. A JSON-escaped log line is at most 6 bytes per
# text byte plus a small wrapper, and the text the API returns is at least a sixth of its file
# bytes. So a whole log of fewer than max-size / ROTATION_RATIO text bytes has never rotated.
ROTATION_RATIO = 8
STAMP_RE = re.compile(
    r"\A(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})T(?P<clock>[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:[.][0-9]{1,9})?Z\Z"
)
SIZE_RE = re.compile(r"\A(?P<count>[0-9]{1,9})(?P<unit>[kmgKMG]?)\Z")
DATABASE_ENV_KEY = "database__client"
DATABASE_CLIENTS = frozenset({"sqlite3", "mysql", "mysql2"})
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
# A container's whole json-file log (capped by the render at 3 x 10 MiB) is read in one answer.
MAX_DOCKER_LOG_BODY = 64 * 1024 * 1024
MAX_GHOST_BODY = 64 * 1024
GHOST_TIMEOUT_SECONDS = 3.0
DOCKER_TIMEOUT_SECONDS = 10.0

# The one log read the collector may make: the whole log of a container, stdout and stderr, each
# line with its Docker timestamp. Exactly this text; no tail, no since, no follow.
LOGS_PATH = re.compile(
    r"\A/containers/(?P<id>[0-9a-f]{64})/logs\?stdout=true&stderr=true&timestamps=true\Z"
)
LOG_LINE_RE = re.compile(
    r"\A(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})T(?P<clock>[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:[.][0-9]{1,9})?Z (?P<text>.*)\Z",
    re.DOTALL,
)
# The reasons a site's errors answer can be unavailable, as the collector writes them.
LOG_REASONS = frozenset(
    {
        "not-collected",
        "source-unreadable",
        "log-too-large",
        "unparsable-format",
    }
)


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
    SITE_DATABASE = "rule: the site's database client"
    SITE_LOG = "rule: the site's log reading"
    LOG_FRAME = "rule: a log frame is not a stdout or stderr frame"
    LOG_LINE = "rule: a log line has no timestamp"
    LOG_JSON = "rule: a log line is not a JSON object with a numeric level"


class RefusedError(ValueError):
    """Something this program will not act on. The message names the rule, never a value."""

    def __init__(self, rule: Rule) -> None:
        super().__init__(rule.value)
        self.rule = rule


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
class LogReading:
    """What the collector read of one container's log.

    When ok, oldest is the time of the first line of the log (None for an empty log), errors are
    the times of its error-level lines that are at or after retained_from, in order, and every
    error-level line before retained_from has been dropped. When not ok, reason says why and
    nothing else is trusted.
    """

    ok: bool
    reason: str | None
    oldest: int | None = None
    errors: tuple[int, ...] = ()
    retained_from: int = 0
    rotation_free: bool = False

    def as_json(self) -> dict[str, object]:
        """Return the snapshot form of this reading: times and a reason, never a line."""
        return {
            "ok": self.ok,
            "reason": self.reason,
            "oldest": self.oldest,
            "errors": list(self.errors),
            "retained_from": self.retained_from,
            "rotation_free": self.rotation_free,
        }


NOT_COLLECTED = LogReading(ok=False, reason="not-collected")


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
    database_client: str | None = None
    log: LogReading = NOT_COLLECTED
    # Collector-only, never in the snapshot: the container's creation time and its log size cap.
    created: int | None = None
    log_max_bytes: int | None = None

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
            "database_client": self.database_client,
            "log": self.log.as_json(),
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


def allowed_path(path: str) -> bool:
    """Return whether path is one of the three GETs the collector may make.

    Those are the container list, one container's inspection and one container's whole log.
    Nothing else is allowed, and a path that only starts like one of them is not.
    """
    return (
        path == LIST_PATH
        or INSPECT_PATH.match(path) is not None
        or LOGS_PATH.match(path) is not None
    )


def docker_request(socket_path: str, path: str, cap: int) -> bytes:
    """GET one allowed path from the Docker socket and return the body, read up to cap bytes.

    Raises:
        RefusedError: the path is not allowed (nothing is sent), the daemon did not answer 200,
            or the answer is larger than cap.
    """
    if not allowed_path(path):
        raise RefusedError(Rule.PATH)
    connection = _UnixConnection(socket_path, DOCKER_TIMEOUT_SECONDS)
    try:
        connection.request("GET", path, headers={"Host": "docker"})
        response = connection.getresponse()
        body = response.read(cap + 1)
    except (OSError, http.client.HTTPException) as error:
        raise RefusedError(Rule.NO_ANSWER) from error
    finally:
        connection.close()
    if response.status != http.client.OK:
        raise RefusedError(Rule.NOT_200)
    if len(body) > cap:
        raise RefusedError(Rule.TOO_LARGE)
    return body


def docker_get(socket_path: str, path: str) -> object:
    """GET one of the two JSON paths from the Docker socket and return the parsed JSON.

    Raises:
        RefusedError: the path is not allowed, the daemon did not answer 200, or the answer is
            too large or not JSON.
    """
    body = docker_request(socket_path, path, MAX_DOCKER_BODY)
    try:
        return json.loads(body)
    except ValueError as error:
        raise RefusedError(Rule.NOT_JSON) from error


def logs_path(container: str) -> str:
    """Return the one log path for a container id (a 64-digit hex id, already checked)."""
    return f"/containers/{container}/logs?stdout=true&stderr=true&timestamps=true"


def database_client_of(config: dict[str, object]) -> str | None:
    """Return the running container's database client, or None.

    Only the one environment entry named database__client is read, and only its value is kept:
    no other environment entry is looked at, stored or returned.
    """
    env = config.get("Env")
    if not isinstance(env, list):
        return None
    prefix = DATABASE_ENV_KEY + "="
    for entry in env:
        if isinstance(entry, str) and entry.startswith(prefix):
            value = entry[len(prefix) :]
            return value if value in DATABASE_CLIENTS else None
    return None


def log_max_bytes_of(host_config: object) -> int | None:
    """Return the json-file max-size of a container's log config, or None when it is not one the
    reader can bound (another driver, or no size cap)."""
    if not isinstance(host_config, dict):
        return None
    log_config = host_config.get("LogConfig")
    if not isinstance(log_config, dict) or log_config.get("Type") != "json-file":
        return None
    options = log_config.get("Config")
    if not isinstance(options, dict):
        return None
    return size_bytes(options.get("max-size"))


def demultiplex(body: bytes) -> bytes:
    """Return the log text from Docker's framed stream: each frame is a stream kind (1 or 2),
    three zero bytes, a big-endian size, then that many bytes.

    Raises:
        RefusedError: a frame header is not that shape, or a frame is cut short.
    """
    text = bytearray()
    offset = 0
    while offset < len(body):
        if len(body) - offset < 8 or body[offset] not in (1, 2):
            raise RefusedError(Rule.LOG_FRAME)
        if body[offset + 1 : offset + 4] != b"\0\0\0":
            raise RefusedError(Rule.LOG_FRAME)
        size = int.from_bytes(body[offset + 4 : offset + 8], "big")
        payload = body[offset + 8 : offset + 8 + size]
        if len(payload) != size:
            raise RefusedError(Rule.LOG_FRAME)
        text += payload
        offset += 8 + size
    return bytes(text)


def epoch_of(date: str, clock: str) -> int:
    """Return the whole seconds of a UTC date and clock, as the Docker timestamp gives them."""
    return calendar.timegm(time.strptime(f"{date} {clock}", "%Y-%m-%d %H:%M:%S"))


def parse_line(raw: bytes) -> tuple[int, int]:
    """Return (the line's time in whole seconds, its numeric level) for one log line.

    Raises:
        RefusedError: the line has no Docker timestamp, or its text is not a JSON object with a
            numeric level.
    """
    try:
        line = LOG_LINE_RE.match(raw.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise RefusedError(Rule.LOG_LINE) from error
    if line is None:
        raise RefusedError(Rule.LOG_LINE)
    when = epoch_of(line.group("date"), line.group("clock"))
    try:
        payload = json.loads(line.group("text"))
    except ValueError as error:
        raise RefusedError(Rule.LOG_JSON) from error
    level = payload.get("level") if isinstance(payload, dict) else None
    if isinstance(level, bool) or not isinstance(level, int):
        raise RefusedError(Rule.LOG_JSON)
    return when, level


def size_bytes(text: object) -> int | None:
    """Return a json-file max-size such as "10m" in bytes, or None when it is not one."""
    if not isinstance(text, str):
        return None
    match = SIZE_RE.match(text)
    if match is None:
        return None
    scale = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[match.group("unit").lower()]
    return int(match.group("count")) * scale


def stamp_epoch(text: object) -> int | None:
    """Return the whole seconds of a Docker RFC 3339 timestamp, or None when it is not one."""
    if not isinstance(text, str):
        return None
    match = STAMP_RE.match(text)
    if match is None:
        return None
    return epoch_of(match.group("date"), match.group("clock"))


def log_reading(
    body: bytes,
    now: int,
    created: int | None = None,
    max_bytes: int | None = None,
) -> LogReading:
    """Return what the log says: its first line's time and the times of its error-level lines.

    Any frame or line that is not in the format read makes the whole reading unavailable: an
    unknown format is never read as "no errors".
    """
    oldest: int | None = None
    stamps: list[int] = []
    try:
        for raw in demultiplex(body).split(b"\n"):
            if not raw:
                continue
            when, level = parse_line(raw)
            oldest = when if oldest is None else min(oldest, when)
            if level >= ERROR_LEVEL_MIN:
                stamps.append(when)
    except RefusedError:
        return LogReading(ok=False, reason="unparsable-format")
    rotation_free = False
    if created is not None and max_bytes is not None:
        rotation_free = len(demultiplex(body)) < max_bytes // ROTATION_RATIO
    retained_from = now - LOG_RETENTION_SECONDS
    kept = sorted(item for item in stamps if item >= retained_from)
    if len(kept) > MAX_ERROR_STAMPS:
        cut = len(kept) - MAX_ERROR_STAMPS
        retained_from = max(retained_from, kept[cut - 1] + 1)
        kept = kept[cut:]
    return LogReading(
        ok=True,
        reason=None,
        oldest=oldest,
        errors=tuple(kept),
        retained_from=retained_from,
        rotation_free=rotation_free,
    )


def read_log(
    socket_path: str,
    container: str,
    now: int,
    created: int | None = None,
    max_bytes: int | None = None,
) -> LogReading:
    """Return the reading of one container's log. A refused read is a reading that is not ok."""
    try:
        body = docker_request(socket_path, logs_path(container), MAX_DOCKER_LOG_BODY)
    except RefusedError as error:
        if error.rule is Rule.TOO_LARGE:
            return LogReading(ok=False, reason="log-too-large")
        return LogReading(ok=False, reason="source-unreadable")
    return log_reading(body, now, created, max_bytes)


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
        database_client=database_client_of(config),
        created=stamp_epoch(top.get("Created")),
        log_max_bytes=log_max_bytes_of(top.get("HostConfig")),
    )


def collect_sites(socket_path: str, now: int) -> tuple[list[Site], list[str]]:
    """Return the sites running on this host, and one refusal line per container refused.

    A site whose log cannot be read is still a site: its log reading says why it is unavailable.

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
            log = read_log(socket_path, container, now, site.created, site.log_max_bytes)
            sites.append(replace_log(site, log))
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


def replace_log(site: Site, log: LogReading) -> Site:
    """Return the site with its log reading set."""
    return dataclasses.replace(site, log=log)


def render_snapshot(sites: list[Site], now: int) -> str:
    """Return the snapshot file's text."""
    return json.dumps(
        {
            "schema": SNAPSHOT_SCHEMA,
            "collected_at": now,
            "sites": [site.as_json() for site in sites],
        },
        separators=(",", ":"),
        sort_keys=True,
    )


def run_collect(socket_path: str, output: Path, now: int) -> int:
    """Write one snapshot. Return 0, or 1 when a container was refused or the socket failed.

    A failed read writes nothing: the old snapshot ages out, and the reader says unavailable.
    """
    try:
        sites, refusals = collect_sites(socket_path, now)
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
    database = entry.get("database_client")
    if database is not None and (not isinstance(database, str) or database not in DATABASE_CLIENTS):
        raise RefusedError(Rule.SITE_DATABASE)
    return Site(
        uid=uid,
        colour=as_str(entry.get("colour")),
        running=entry.get("running") is True,
        image=as_str(entry.get("image")),
        digest=digest,
        host_ip=host_ip,
        host_port=host_port,
        database_client=database,
        log=parse_log(entry.get("log")),
    )


def parse_log(value: object) -> LogReading:
    """Return a site's log reading from the snapshot.

    Raises:
        RefusedError: the reading is not shaped as the collector writes it, or names a reason it
            does not write.
    """
    entry = as_dict(value)
    ok = entry.get("ok")
    if not isinstance(ok, bool):
        raise RefusedError(Rule.SITE_LOG)
    reason = entry.get("reason")
    if reason is not None and (not isinstance(reason, str) or reason not in LOG_REASONS):
        raise RefusedError(Rule.SITE_LOG)
    if ok != (reason is None):
        raise RefusedError(Rule.SITE_LOG)
    rotation_free = entry.get("rotation_free")
    if not isinstance(rotation_free, bool):
        raise RefusedError(Rule.SITE_LOG)
    oldest = entry.get("oldest")
    if oldest is not None:
        oldest = as_int(oldest)
    errors = tuple(as_int(item) for item in as_list(entry.get("errors")))
    return LogReading(
        ok=ok,
        reason=reason if isinstance(reason, str) else None,
        oldest=oldest if isinstance(oldest, int) else None,
        errors=errors,
        retained_from=as_int(entry.get("retained_from")),
        rotation_free=rotation_free,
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
    uid: int, sites: list[Site], fetch: Fetch, now: float, since: int | None = None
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
        "databaseClient": site.database_client,
        "observed_at": int(now),
        "errors": errors_answer(site.log, since, now),
    }


def parse_since(query: str) -> tuple[bool, int | None]:
    """Return (valid, since): valid when the query is empty or exactly one since=<seconds>.

    since is None when the query holds no since parameter.
    """
    if not query:
        return True, None
    parsed = urllib.parse.parse_qs(query, keep_blank_values=True, strict_parsing=False)
    values = parsed.get("since", [])
    if list(parsed) != ["since"] or len(values) != 1:
        return False, None
    if re.fullmatch(r"[0-9]{1,12}", values[0]) is None:
        return False, None
    return True, int(values[0])


def errors_answer(log: LogReading, since: int | None, now: float) -> dict[str, object]:
    """Return the errors part of a site's answer: a count only when the log covers the window.

    Every other case is available false with the reason. A window that starts before the log
    begins, or before the retained errors, is never counted as fewer errors.
    """
    if since is None:
        return {"available": False, "reason": "no-window"}
    if since > now:
        return {"available": False, "reason": "window-ahead-of-clock"}
    if not log.ok:
        return {"available": False, "reason": log.reason or "not-collected"}
    if log.oldest is None:
        return {"available": False, "reason": "no-log-lines"}
    if not log.rotation_free and since < log.oldest:
        return {"available": False, "reason": "window-before-log"}
    if since < log.retained_from:
        return {"available": False, "reason": "window-beyond-retention"}
    count = sum(1 for item in log.errors if item >= since)
    return {"available": True, "count": count, "since": since}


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
            valid, since = parse_since(parts.query)
            if not valid:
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
            status, body = read_site(int(site_match.group("uid")), sites, config.fetch, now, since)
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
